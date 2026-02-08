package com.security.plugin.logic;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class RuleManager {
    private static final String DEFAULT_RULES_FILE = "rules.json";
    private RuleConfig currentConfig;
    private final Gson gson;

    public RuleManager() {
        this.gson = new GsonBuilder().setPrettyPrinting().create();
        this.currentConfig = loadRules();
    }

    public RuleConfig getCurrentConfig() {
        return currentConfig;
    }

    public void saveRules(RuleConfig config) {
        this.currentConfig = config;
        try (Writer writer = new FileWriter(DEFAULT_RULES_FILE)) {
            gson.toJson(config, writer);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    public void loadRules(File file) {
        if (file != null && file.exists()) {
            try (Reader reader = new FileReader(file)) {
                this.currentConfig = gson.fromJson(reader, RuleConfig.class);
            } catch (IOException e) {
                e.printStackTrace();
            }
        }
    }

    private RuleConfig loadRules() {
        File file = new File(DEFAULT_RULES_FILE);
        if (file.exists()) {
            try (Reader reader = new FileReader(file)) {
                return gson.fromJson(reader, RuleConfig.class);
            } catch (IOException e) {
                e.printStackTrace();
            }
        }
        
        // Return default if not exists
        RuleConfig defaultRules = new RuleConfig();
        defaultRules.setSinks(new ArrayList<>(Arrays.asList(
            new SinkRule("java.lang.Runtime", "exec"),
            new SinkRule("java.lang.ProcessBuilder", "command"),
            new SinkRule("java.lang.ProcessBuilder", "start"),
            new SinkRule("java.sql.Statement", "executeQuery"),
            new SinkRule("java.sql.Statement", "executeUpdate"),
            new SinkRule("java.sql.Statement", "execute"),
            new SinkRule("java.sql.PreparedStatement", "executeQuery"), // Sometimes risky if created via string concat
            new SinkRule("java.net.URL", "openConnection"),
            new SinkRule("java.net.URL", "openStream"),
            new SinkRule("java.io.ObjectInputStream", "readObject"),
            new SinkRule("com.alibaba.fastjson.JSON", "parseObject")
        )));
        defaultRules.setSources(new ArrayList<>(Arrays.asList(
            "org.springframework.web.bind.annotation.RequestMapping",
            "org.springframework.web.bind.annotation.GetMapping",
            "org.springframework.web.bind.annotation.PostMapping"
        )));
        
        // Save default for first run
        saveRules(defaultRules);
        
        return defaultRules;
    }
}
