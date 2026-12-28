package com.payneteasy.nginxauth.ldap;

import org.junit.Test;

import javax.naming.NamingException;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

public class LdapPrincipalTest {

    private static final LdapAttributeNames NAMES = new LdapAttributeNames("uid", "displayName", "memberOf");

    @Test
    public void severalUidsAreRefused() throws Exception {
        assertEquals("mallory", read(attributes("uid", "mallory")).getCanonicalUid());
        refused(attributes("uid", "mallory", "alice"));
        refused(attributes("uid"));
        refused(new BasicAttributes(true));
    }

    @Test
    public void groupsReturnedInPartsAreRefusedUnlessComplete() throws Exception {
        BasicAttributes attributes = attributes("uid", "alice");
        assertEquals(List.of(), read(attributes).getGroups());
        attributes.put(attribute("memberOf;range=0-*", "cn=ops,ou=g"));
        assertEquals(List.of("cn=ops,ou=g"), read(attributes).getGroups());

        attributes = attributes("uid", "alice");
        attributes.put(attribute("MemberOf;Range=0-1499", "cn=ops,ou=g"));
        refused(attributes);
        BasicAttributes tail = attributes("uid", "alice");
        tail.put(attribute("memberOf;range=1500-*", "cn=ops,ou=g"));
        refused(tail);
        // Active Directory adds an empty attribute with the plain name
        attributes.put(new BasicAttribute("memberOf"));
        refused(attributes);
    }

    private static LdapPrincipal read(BasicAttributes aAttributes) throws NamingException {
        return LdapPrincipal.fromAttributes(aAttributes, NAMES, 1L, "typed");
    }

    private static void refused(BasicAttributes aAttributes) {
        try {
            read(aAttributes);
        } catch (NamingException expected) {
            return;
        }
        fail("accepted " + aAttributes);
    }

    private static BasicAttributes attributes(String aName, String... aValues) {
        BasicAttributes attributes = new BasicAttributes(true);
        attributes.put(attribute(aName, aValues));
        return attributes;
    }

    private static BasicAttribute attribute(String aName, String... aValues) {
        BasicAttribute attribute = new BasicAttribute(aName);
        for (String value : aValues) {
            attribute.add(value);
        }
        return attribute;
    }
}
