package com.payneteasy.nginxauth.service.impl;

import com.payneteasy.nginxauth.ldap.LdapAttributeNames;
import com.payneteasy.nginxauth.ldap.LdapPrincipal;
import com.payneteasy.nginxauth.service.DirectoryUnavailableException;
import com.payneteasy.nginxauth.service.PasswordChangeOutcomeUnknownException;
import com.payneteasy.nginxauth.service.IAuthService;
import com.payneteasy.nginxauth.service.IOneTimePasswordService;
import com.payneteasy.nginxauth.service.UserMustChangePasswordException;
import com.payneteasy.nginxauth.util.SettingsManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.naming.*;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.DirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.ldap.InitialLdapContext;
import java.util.Properties;
import java.util.function.LongSupplier;

import static com.payneteasy.nginxauth.util.StringUtils.escapeDN;

/**
 *
 */
public class AuthServiceImpl implements IAuthService {

    private static final Logger LOG = LoggerFactory.getLogger(AuthServiceImpl.class);

    private static final String[] USER_INFO_ATTRS = {
            "cn", "gecos", "uid", "uidNumber", "authTimestamp", "pwdFailedTime",
            "pwdChangedTime", "pwdReset", "pwdFailureTime", "pwdAccountLockedTime", "host"
    };

    interface AttributeReader {
        Attributes read(InitialLdapContext aContext, String aDn, String[] aAttributes) throws NamingException;
    }

    public AuthServiceImpl() {
        this(OneTimePasswordServiceImpl.getInstance(), binder(SettingsManager.getLdapUrl(),
                SettingsManager.getLdapConnectTimeoutSeconds() * 1000, SettingsManager.getLdapReadTimeoutSeconds() * 1000));
    }

    AuthServiceImpl(IOneTimePasswordService otp, LdapBinder binder) {
        this(otp, binder, InitialLdapContext::getAttributes, null, System::currentTimeMillis);
    }

    AuthServiceImpl(IOneTimePasswordService otp, LdapBinder binder, AttributeReader reader, LdapAttributeNames names, LongSupplier clock) {
        this.theOneTimePasswordService = otp;
        this.theLdapBinder = binder;
        this.theAttributeReader = reader;
        this.theAttributeNames = names;
        this.theClock = clock;
    }

    @Override
    public LdapPrincipal authenticatePrincipal(String aUsername, String aPassword) throws AuthenticationException, UserMustChangePasswordException {
        LdapAttributeNames names = theAttributeNames != null ? theAttributeNames : LdapAttributeNames.fromSettings();
        try {
            InitialLdapContext context = createInitialLdapContext(aUsername, aPassword);
            try {
                Attributes attributes = theAttributeReader.read(context, buildUserDn(aUsername), names.asArray());
                return LdapPrincipal.fromAttributes(attributes, names, theClock.getAsLong(), aUsername);
            } finally {
                context.close();
            }

        } catch (AuthenticationException e) {
            LOG.error("Can't connect to ldap: "+e.getLocalizedMessage());
            throw new AuthenticationException("Authentication failed");

        } catch (NoPermissionException e) {
            LOG.error("User must change password: " + e.getExplanation());
            throw new UserMustChangePasswordException();

        } catch (NamingException e) {
            throwIfUnavailable(e);
            LOG.error("Can't read ldap principal: " + e.getExplanation());
            throw new AuthenticationException("Authentication failed");
        }
    }

    @Override
    public void authenticate(String aUsername, String aPassword, boolean aCanCheckAccess) throws AuthenticationException, UserMustChangePasswordException {
        try {
            InitialLdapContext context = createInitialLdapContext(aUsername, aPassword);
            try {
                checkAccess(aUsername, context, aCanCheckAccess);
            } finally {
                context.close();
            }

        } catch (AuthenticationException e) {
            LOG.error("Can't connect to ldap: "+e.getLocalizedMessage());
            throw new AuthenticationException("Authentication failed");

        } catch (NoPermissionException e) {
            // http://blogs.nologin.es/rickyepoderi/index.php/archives/57-LDAP-password-policies-and-JavaEE.html
            LOG.error("User must change password: " + e.getExplanation());
            throw new UserMustChangePasswordException();

        } catch (NamingException e) {
            throwIfUnavailable(e);
            LOG.error("Can't connect to ldap: " + e.getExplanation(), e);
            throw new AuthenticationException("Authentication failed");
        }
    }

    private InitialLdapContext createInitialLdapContext(String aUsername, String aPassword) throws NamingException {
        return theLdapBinder.bind(buildUserDn(aUsername), aPassword);
    }

    /** Without the timeouts a hanging directory would take every request thread, auth_request included. */
    static LdapBinder binder(String aUrl, int aConnectTimeoutMillis, int aReadTimeoutMillis) {
        if (aConnectTimeoutMillis < 1 || aReadTimeoutMillis < 1) {
            throw new IllegalArgumentException("LDAP_CONNECT_TIMEOUT_SECONDS and LDAP_READ_TIMEOUT_SECONDS must be >= 1");
        }
        return (dn, password) -> {
            LOG.debug("Connecting to ldap with {}...", dn);

            Properties env = new Properties();
            env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
            env.put(Context.PROVIDER_URL           , aUrl);
            env.put(Context.SECURITY_PRINCIPAL     , dn);
            env.put(Context.SECURITY_CREDENTIALS   , password);
            env.put("com.sun.jndi.ldap.connect.timeout", String.valueOf(aConnectTimeoutMillis));
            env.put("com.sun.jndi.ldap.read.timeout"   , String.valueOf(aReadTimeoutMillis));

            return new InitialLdapContext(env, null);
        };
    }

    /**
     * No answer, or the directory reports trouble of its own. The bare {@link NamingException} is what JNDI throws
     * for a read timeout and for server-side errors; a wrong password always is an {@link AuthenticationException}.
     */
    private static void throwIfUnavailable(NamingException e) throws DirectoryUnavailableException {
        if (e instanceof CommunicationException || e instanceof ServiceUnavailableException
                || e instanceof InsufficientResourcesException || e instanceof LimitExceededException || e.getClass() == NamingException.class) {
            LOG.error("Ldap is unavailable: " + e.getExplanation(), e);
            throw new DirectoryUnavailableException("Can't connect to ldap server");
        }
    }

    /** A result code from the directory: an operation it refused has changed nothing. */
    private static boolean isAnswer(NamingException e) {
        return !(e instanceof CommunicationException)
                && (e.getClass() != NamingException.class || String.valueOf(e.getExplanation()).contains("LDAP: error code"));
    }

    private String buildUserDn(String aUsername) {
        return String.format("cn=%s,%s"
                    , escapeDN(aUsername)
                    , SettingsManager.getLdapUsersDn()
            );
    }

    private void checkAccess(String aUsername, InitialLdapContext context, boolean aCanCheckAccess) throws NamingException {
        if (aCanCheckAccess) {
            context.getAttributes(buildUserDn(aUsername), USER_INFO_ATTRS);
        }
    }

    @Override
    public void authenticate(String aUsername, String aPassword, long aCode, boolean aCanCheckAccess) throws AuthenticationException, UserMustChangePasswordException {

        try {
            authenticate(aUsername, aPassword, aCanCheckAccess);
        } catch (AuthenticationException e) {
            theOneTimePasswordService.dummyCheck(aCode);
            throw e;
        }

        if (!theOneTimePasswordService.checkCode(aUsername, aCode)) {
            LOG.debug("OTP verification failed for user {}", aUsername);
            throw new AuthenticationException("Authentication failed");
        }
    }

    private final IOneTimePasswordService theOneTimePasswordService;
    private final LdapBinder theLdapBinder;
    private final AttributeReader theAttributeReader;
    private final LdapAttributeNames theAttributeNames;
    private final LongSupplier theClock;

    public void changePassword(String aUsername, String aCurrentPassword, String aNewPassword) throws AuthenticationException {
        boolean bound = false;
        try {

            InitialLdapContext context = createInitialLdapContext(aUsername, aCurrentPassword);
            bound = true;
            try {

                ModificationItem[] modificationItems = {
                        new ModificationItem(DirContext.REMOVE_ATTRIBUTE, new BasicAttribute("userPassword", aCurrentPassword)),
                        new ModificationItem(DirContext.ADD_ATTRIBUTE   , new BasicAttribute("userPassword", aNewPassword))
                };

                context.modifyAttributes(buildUserDn(aUsername), modificationItems);
            } finally {
                context.close();
            }
        } catch (AuthenticationException e) {
            LOG.error("Can't connect to ldap: "+e.getLocalizedMessage());
            throw new AuthenticationException("Password change failed");

        } catch (NamingException e) {
            try {
                throwIfUnavailable(e);
            } catch (DirectoryUnavailableException unavailable) {
                throw bound && !isAnswer(e) ? new PasswordChangeOutcomeUnknownException(unavailable.getExplanation()) : unavailable;
            }
            LOG.error("Can't connect to ldap: " + e.getExplanation(), e);
            throw new AuthenticationException("Password change failed");
        }
    }

}
