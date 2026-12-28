package com.payneteasy.nginxauth.admin;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.payneteasy.nginxauth.webauthn.Audit;
import com.payneteasy.nginxauth.webauthn.SecureTokens;
import com.payneteasy.nginxauth.webauthn.WebAuthnContext;
import com.payneteasy.nginxauth.webauthn.WebAuthnException;
import com.payneteasy.nginxauth.webauthn.WebAuthnService.GrantSpec;
import com.payneteasy.nginxauth.webauthn.WebAuthnService.ResetResult;
import com.payneteasy.nginxauth.webauthn.storage.EnrollmentGrant;
import com.payneteasy.nginxauth.webauthn.storage.FileCredentialRepository;
import com.payneteasy.nginxauth.webauthn.storage.StoredCredential;
import com.payneteasy.nginxauth.webauthn.storage.UserRecord;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * Admin API on the loopback-only admin connector. Authenticated by WEBAUTHN_ADMIN_TOKEN only.
 */
public class AdminServlet extends HttpServlet {

    static final int MAX_BODY_BYTES = 8 * 1024;
    static final int MAX_TTL_HOURS  = 24 * 30;
    static final int MAX_USES       = 10;

    private static final String NEW_UID = "nothing was known about this uid; check the spelling, the directory is not asked";

    private static final Set<String> GRANT_KEYS = Set.of("uid", "issuedBy", "ttlHours", "uses");
    private static final Set<String> RESET_KEYS = Set.of("uid", "issuedBy", "ttlHours", "uses", "grant");

    private final WebAuthnContext webauthn;
    private final String          expectedAuthorization;

    public AdminServlet(WebAuthnContext aWebauthn) {
        webauthn = aWebauthn;
        expectedAuthorization = "Bearer " + aWebauthn.config().getAdminToken();
    }

    @Override
    protected void service(HttpServletRequest aRequest, HttpServletResponse aResponse) throws IOException {
        aResponse.setHeader("Cache-Control", "no-store");
        if (!SecureTokens.constantTimeEquals(expectedAuthorization, aRequest.getHeader("Authorization"))) {
            Audit.log("admin_auth_failed", "path", aRequest.getRequestURI(), "ip", aRequest.getRemoteAddr());
            error(aResponse, HttpServletResponse.SC_UNAUTHORIZED, "unauthorized");
            return;
        }
        String path = aRequest.getPathInfo();
        try {
            if ("POST".equals(aRequest.getMethod()) && "/reset".equals(path)) {
                JsonObject body = body(aRequest);
                checkKeys(body, RESET_KEYS);
                String uid = uid(string(body, "uid"));
                String issuedBy = issuedBy(body);
                boolean withGrant = bool(body, "grant");
                if (!withGrant && (body.has("ttlHours") || body.has("uses"))) {
                    throw new IllegalArgumentException("ttlHours and uses need grant=true");
                }
                ResetResult result = webauthn.service().adminReset(uid, withGrant ? grantSpec(body) : null, issuedBy);
                if (!result.found() && !withGrant) {
                    error(aResponse, HttpServletResponse.SC_NOT_FOUND, "nothing to reset: this uid has no keys, enrollment secret or sessions; check the spelling");
                    return;
                }
                JsonObject out = ok();
                out.addProperty("removedKeys", result.removedKeys());
                out.addProperty("endedSessions", result.endedSessions());
                if (!result.found()) {
                    out.addProperty("warning", NEW_UID);
                }
                result.secret().ifPresent(s -> out.addProperty("secret", s));
                json(aResponse, HttpServletResponse.SC_OK, out);
            } else if ("POST".equals(aRequest.getMethod()) && "/grant".equals(path)) {
                JsonObject body = body(aRequest);
                checkKeys(body, GRANT_KEYS);
                String uid = uid(string(body, "uid"));
                GrantSpec grant = grantSpec(body);
                boolean firstRecord = webauthn.repository().find(uid).isEmpty();
                String secret = webauthn.service().adminIssueGrant(uid, grant);
                JsonObject out = ok();
                if (firstRecord) {
                    out.addProperty("warning", NEW_UID);
                }
                out.addProperty("secret", secret);
                json(aResponse, HttpServletResponse.SC_OK, out);
            } else if ("GET".equals(aRequest.getMethod()) && "/user".equals(path)) {
                String uid = uid(aRequest.getParameter("uid"));
                json(aResponse, HttpServletResponse.SC_OK, show(uid));
            } else {
                error(aResponse, HttpServletResponse.SC_NOT_FOUND, "not found");
            }
        } catch (IllegalArgumentException e) {
            error(aResponse, HttpServletResponse.SC_BAD_REQUEST, e.getMessage());
        } catch (WebAuthnException e) {
            error(aResponse, HttpServletResponse.SC_BAD_REQUEST, e.reason());
        }
    }

    private JsonObject show(String aUid) {
        JsonObject out = ok();
        Optional<UserRecord> record = webauthn.repository().find(aUid);
        out.addProperty("uid", record.map(UserRecord::uid).orElse(aUid));
        out.addProperty("found", record.isPresent());
        JsonArray credentials = new JsonArray();
        if (record.isPresent()) {
            for (StoredCredential credential : record.get().credentials()) {
                JsonObject c = new JsonObject();
                c.addProperty("credential", Audit.cred(credential.credentialId()));
                c.addProperty("name", credential.name());
                c.addProperty("aaguid", credential.aaguid());
                c.addProperty("kind", credential.backupEligible() ? "multi-device" : "single-device");
                c.addProperty("createdAt", Instant.ofEpochMilli(credential.createdAt()).toString());
                c.addProperty("lastUsedAt", credential.lastUsedAt() == 0L ? null : Instant.ofEpochMilli(credential.lastUsedAt()).toString());
                credentials.add(c);
            }
            EnrollmentGrant grant = record.get().enrollmentGrant();
            if (grant != null) {
                JsonObject g = new JsonObject();
                g.addProperty("grantId", grant.grantId());
                g.addProperty("expiresAt", Instant.ofEpochMilli(grant.expiresAt()).toString());
                g.addProperty("usesLeft", grant.usesLeft());
                g.addProperty("issuedBy", grant.issuedBy());
                out.add("enrollmentGrant", g);
            }
        }
        out.add("credentials", credentials);
        return out;
    }

    private static GrantSpec grantSpec(JsonObject aBody) {
        long ttlHours = number(aBody, "ttlHours", 24);
        long uses = number(aBody, "uses", 1);
        if (ttlHours < 1 || ttlHours > MAX_TTL_HOURS) {
            throw new IllegalArgumentException("ttlHours must be 1.." + MAX_TTL_HOURS);
        }
        if (uses < 1 || uses > MAX_USES) {
            throw new IllegalArgumentException("uses must be 1.." + MAX_USES);
        }
        return new GrantSpec(ttlHours, (int) uses, issuedBy(aBody));
    }

    private static String issuedBy(JsonObject aBody) {
        String issuedBy = string(aBody, "issuedBy");
        if (issuedBy == null || issuedBy.isBlank() || issuedBy.length() > 128) {
            throw new IllegalArgumentException("issuedBy is required");
        }
        return issuedBy;
    }

    /** A reset cannot be undone, so a request that is not fully understood changes nothing. */
    private static void checkKeys(JsonObject aBody, Set<String> aAllowed) {
        for (String key : aBody.keySet()) {
            if (!aAllowed.contains(key)) {
                throw new IllegalArgumentException("unknown field " + key);
            }
        }
    }

    private static String uid(String aUid) {
        if (!FileCredentialRepository.isValidUid(aUid)) {
            throw new IllegalArgumentException("invalid uid");
        }
        return aUid;
    }

    private static JsonObject body(HttpServletRequest aRequest) throws IOException {
        byte[] bytes;
        try (InputStream in = aRequest.getInputStream()) {
            bytes = in.readNBytes(MAX_BODY_BYTES + 1);
        }
        if (bytes.length > MAX_BODY_BYTES) {
            throw new IllegalArgumentException("body too large");
        }
        try (JsonReader reader = new JsonReader(new StringReader(new String(bytes, StandardCharsets.UTF_8)))) {
            reader.setStrictness(Strictness.STRICT);
            JsonObject body = new JsonObject();
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                // JsonParser would keep the last one silently
                if (body.has(name)) {
                    throw new IllegalArgumentException("duplicate field");
                }
                body.add(name, JsonParser.parseReader(reader));
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw new IllegalArgumentException("trailing data");
            }
            return body;
        } catch (IOException | RuntimeException e) {
            throw new IllegalArgumentException("malformed JSON");
        }
    }

    private static String string(JsonObject aObject, String aKey) {
        JsonElement value = aObject.get(aKey);
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString() ? value.getAsString() : null;
    }

    private static boolean bool(JsonObject aObject, String aKey) {
        JsonElement value = aObject.get(aKey);
        if (value == null) {
            return false;
        }
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean()) {
            throw new IllegalArgumentException(aKey + " must be true or false");
        }
        return value.getAsBoolean();
    }

    private static long number(JsonObject aObject, String aKey, long aDefault) {
        JsonElement value = aObject.get(aKey);
        if (value == null) {
            return aDefault;
        }
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber() || value.getAsDouble() != value.getAsLong()) {
            throw new IllegalArgumentException(aKey + " must be an integer");
        }
        return value.getAsLong();
    }

    private static JsonObject ok() {
        JsonObject out = new JsonObject();
        out.addProperty("ok", true);
        return out;
    }

    private static void error(HttpServletResponse aResponse, int aStatus, String aMessage) throws IOException {
        JsonObject out = new JsonObject();
        out.addProperty("ok", false);
        out.addProperty("error", aMessage);
        json(aResponse, aStatus, out);
    }

    private static void json(HttpServletResponse aResponse, int aStatus, JsonObject aBody) throws IOException {
        aResponse.setStatus(aStatus);
        aResponse.setContentType("application/json; charset=UTF-8");
        aResponse.getWriter().write(aBody.toString());
    }
}
