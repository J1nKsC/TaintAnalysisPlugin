package com.security.plugin.settings;

import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.components.PersistentStateComponent;
import com.intellij.openapi.components.State;
import com.intellij.openapi.components.Storage;
import com.intellij.util.xmlb.XmlSerializerUtil;
import com.security.plugin.logic.RuleConfig;
import com.security.plugin.logic.SinkRule;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@State(
    name = "com.security.plugin.settings.TaintSettingsState",
    storages = @Storage("TaintAnalysisPlugin.xml")
)
public class TaintSettingsState implements PersistentStateComponent<TaintSettingsState> {

    public List<SinkRule> sinks = new ArrayList<>();
    public List<String> sources = new ArrayList<>();
    public String analysisMode = "SINK_ONLY"; // SINK_ONLY or SOURCE_TO_SINK
    public String jsonConfig = ""; // Store the full JSON config

    public static TaintSettingsState getInstance() {
        return ApplicationManager.getApplication().getService(TaintSettingsState.class);
    }

    public TaintSettingsState() {
        // Initialize with default rules if empty
        sinks.addAll(Arrays.asList(
            new SinkRule("java.lang.Runtime", "exec", "RCE"),
            new SinkRule("java.lang.ProcessBuilder", "command", "RCE"),
            new SinkRule("java.lang.ProcessBuilder", "start", "RCE"),
            new SinkRule("java.sql.Statement", "executeQuery", "SQL Injection"),
            new SinkRule("java.sql.Statement", "executeUpdate", "SQL Injection"),
            new SinkRule("java.sql.Statement", "execute", "SQL Injection"),
            new SinkRule("java.sql.Connection", "prepareStatement", "SQL Injection"),
            new SinkRule("org.springframework.jdbc.core.JdbcTemplate", "query", "SQL Injection"),
            new SinkRule("org.springframework.jdbc.core.JdbcTemplate", "update", "SQL Injection"),
            new SinkRule("org.springframework.jdbc.core.JdbcTemplate", "execute", "SQL Injection"),
            new SinkRule("java.net.URL", "openConnection", "SSRF"),
            new SinkRule("java.net.URL", "openStream", "SSRF"),
            new SinkRule("org.apache.http.client.HttpClient", "execute", "SSRF"),
            new SinkRule("okhttp3.Call", "execute", "SSRF"),
            new SinkRule("java.io.ObjectInputStream", "readObject", "Deserialization"),
            new SinkRule("com.alibaba.fastjson.JSON", "parseObject", "Deserialization"),
            new SinkRule("com.fasterxml.jackson.databind.ObjectMapper", "readValue", "Deserialization"),
            new SinkRule("org.yaml.snakeyaml.Yaml", "load", "Deserialization"),
            new SinkRule("java.nio.file.Paths", "get", "Path Traversal"),
            new SinkRule("java.nio.file.Files", "readAllBytes", "Path Traversal"),
            new SinkRule("java.nio.file.Files", "readAllLines", "Path Traversal"),
            new SinkRule("javax.xml.xpath.XPath", "evaluate", "XPath Injection"),
            new SinkRule("javax.naming.Context", "lookup", "JNDI Injection"),
            new SinkRule("javax.naming.directory.DirContext", "search", "JNDI Injection"),
            new SinkRule("org.springframework.expression.ExpressionParser", "parseExpression", "SpEL Injection"),
            new SinkRule("bsh.Interpreter", "eval", "BeanShell Injection"),
            new SinkRule("org.springframework.scripting.bsh.BshScriptEvaluator", "evaluate", "BeanShell Injection"),
            new SinkRule("com.caucho.burlap.io.BurlapInput", "readObject", "Deserialization"),
            new SinkRule("org.exolab.castor.xml.Unmarshaller", "unmarshal", "Deserialization"),
            new SinkRule("org.apache.click.util.PropertyUtils", "getValue", "OGNL Injection"),
            new SinkRule("org.apache.http.client.fluent.Request", "Get", "SSRF"),
            new SinkRule("org.apache.http.client.fluent.Request", "Post", "SSRF"),
            new SinkRule("org.apache.http.client.methods.HttpRequestBase", "setURI", "SSRF"),
            new SinkRule("org.apache.http.impl.client.CloseableHttpClient", "execute", "SSRF"),
            new SinkRule("com.google.common.io.Resources", "asByteSource", "SSRF"),
            new SinkRule("com.google.common.io.Resources", "getResource", "SSRF"),
            new SinkRule("com.google.common.io.Resources", "copy", "SSRF"),
            new SinkRule("java.io.FileOutputStream", "write", "File Write"),
            new SinkRule("java.nio.file.Files", "write", "File Write"),
            new SinkRule("java.nio.file.Files", "writeString", "File Write"),
            new SinkRule("java.nio.file.Files", "copy", "File Write"),
            new SinkRule("java.nio.file.Files", "move", "File Write"),
            new SinkRule("org.apache.commons.io.FileUtils", "write", "File Write"),
            new SinkRule("org.apache.commons.io.FileUtils", "writeByteArrayToFile", "File Write"),
            new SinkRule("org.apache.commons.io.FileUtils", "writeLines", "File Write"),
            new SinkRule("org.apache.commons.io.FileUtils", "writeStringToFile", "File Write"),
            new SinkRule("javax.naming.InitialContext", "lookup", "JNDI Injection"),
            new SinkRule("org.springframework.jndi.JndiTemplate", "lookup", "JNDI Injection"),
            new SinkRule("io.netty.handler.codec.http.DefaultHttpHeaders", "add", "HTTP Header Injection"),
            new SinkRule("io.netty.handler.codec.http.DefaultHttpHeaders", "set", "HTTP Header Injection"),
            new SinkRule("java.sql.DriverManager", "getConnection", "SQL Injection"),
            new SinkRule("javax.el.ExpressionFactory", "createValueExpression", "EL Injection"),
            new SinkRule("javax.el.ExpressionFactory", "createMethodExpression", "EL Injection")
        ));
        sources.addAll(Arrays.asList(
            "org.springframework.web.bind.annotation.RequestMapping",
            "org.springframework.web.bind.annotation.GetMapping",
            "org.springframework.web.bind.annotation.PostMapping",
            "org.springframework.web.bind.annotation.PutMapping",
            "org.springframework.web.bind.annotation.DeleteMapping",
            "org.springframework.web.bind.annotation.PatchMapping",
            "org.springframework.web.bind.annotation.RequestParam",
            "org.springframework.web.bind.annotation.PathVariable",
            "org.springframework.web.bind.annotation.RequestBody"
        ));
    }

    @Override
    public TaintSettingsState getState() {
        return this;
    }

    @Override
    public void loadState(TaintSettingsState state) {
        XmlSerializerUtil.copyBean(state, this);
    }
}
