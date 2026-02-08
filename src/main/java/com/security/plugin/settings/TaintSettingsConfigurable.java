package com.security.plugin.settings;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonSyntaxException;
import com.intellij.openapi.options.Configurable;
import com.intellij.openapi.options.ConfigurationException;
import com.intellij.openapi.util.NlsContexts;
import com.security.plugin.logic.RuleConfig;
import org.jetbrains.annotations.Nullable;

import javax.swing.*;

public class TaintSettingsConfigurable implements Configurable {

    private TaintSettingsComponent mySettingsComponent;
    private final Gson gson = new GsonBuilder().setPrettyPrinting().create();

    @Override
    public @NlsContexts.ConfigurableName String getDisplayName() {
        return "Taint Analysis Rules";
    }

    @Override
    public @Nullable JComponent createComponent() {
        mySettingsComponent = new TaintSettingsComponent();
        return mySettingsComponent.getPanel();
    }

    @Override
    public boolean isModified() {
        TaintSettingsState settings = TaintSettingsState.getInstance();
        String currentJson = mySettingsComponent.getJsonConfig();
        String currentMode = mySettingsComponent.getAnalysisMode();
        return !currentJson.equals(settings.jsonConfig) || !currentMode.equals(settings.analysisMode);
    }

    @Override
    public void apply() throws ConfigurationException {
        TaintSettingsState settings = TaintSettingsState.getInstance();
        String json = mySettingsComponent.getJsonConfig();
        
        try {
            RuleConfig config = gson.fromJson(json, RuleConfig.class);
            if (config != null) {
                settings.sinks = config.getSinks();
                settings.sources = config.getSources();
            }
        } catch (JsonSyntaxException e) {
            throw new ConfigurationException("Invalid JSON format: " + e.getMessage());
        }

        settings.jsonConfig = json;
        settings.analysisMode = mySettingsComponent.getAnalysisMode();
    }

    @Override
    public void reset() {
        TaintSettingsState settings = TaintSettingsState.getInstance();
        
        if (settings.jsonConfig == null || settings.jsonConfig.trim().isEmpty()) {
            // Generate JSON from current sinks/sources if jsonConfig is empty
            RuleConfig config = new RuleConfig();
            config.setSinks(settings.sinks);
            config.setSources(settings.sources);
            settings.jsonConfig = gson.toJson(config);
        }
        
        mySettingsComponent.setJsonConfig(settings.jsonConfig);
        mySettingsComponent.setAnalysisMode(settings.analysisMode);
    }

    @Override
    public void disposeUIResources() {
        mySettingsComponent = null;
    }
}
