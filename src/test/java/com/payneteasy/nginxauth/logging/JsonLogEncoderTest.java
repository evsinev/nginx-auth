package com.payneteasy.nginxauth.logging;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.joran.JoranConfigurator;
import ch.qos.logback.classic.util.LogbackMDCAdapter;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** The JSON encoder from the README works with the logback version of this project. */
public class JsonLogEncoderTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void writesOneJsonObjectPerEvent() throws Exception {
        File file = folder.newFile("json.log");
        LoggerContext context = new LoggerContext();
        context.setMDCAdapter(new LogbackMDCAdapter()); // slf4j does this for the application's own context
        JoranConfigurator configurator = new JoranConfigurator();
        configurator.setContext(context);
        configurator.doConfigure(new ByteArrayInputStream(("""
                <configuration>
                    <property scope="context" name="app-name" value="nginx-auth"/>
                    <appender name="JSON" class="ch.qos.logback.core.FileAppender">
                        <file>%s</file>
                        <encoder class="com.payneteasy.strilog.encoder.json.JsonEncoder"/>
                    </appender>
                    <root level="info"><appender-ref ref="JSON"/></root>
                </configuration>
                """).formatted(file.getAbsolutePath()).getBytes(StandardCharsets.UTF_8)));

        context.getLogger("nginx-auth.audit").info("event=logout uid={}", "alice");
        context.getLogger("test").error("quote \" and\nline break", new IllegalStateException("boom"));
        context.stop();

        List<String> lines = Files.readAllLines(file.toPath());
        assertEquals(2, lines.size());

        JsonObject audit = JsonParser.parseString(lines.get(0)).getAsJsonObject();
        assertEquals("INFO", audit.get("level").getAsString());
        assertEquals("nginx-auth.audit", audit.get("clazz").getAsString());
        assertEquals("event=logout uid={}", audit.get("template").getAsString());
        assertEquals("alice", audit.getAsJsonArray("args").get(0).getAsString());
        assertEquals("nginx-auth", audit.get("app_name").getAsString());

        JsonObject error = JsonParser.parseString(lines.get(1)).getAsJsonObject();
        assertEquals("quote \" and\nline break", error.get("template").getAsString());
        assertTrue(error.get("stacktrace").getAsString().contains("IllegalStateException: boom"));
    }
}
