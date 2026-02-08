package com.security.plugin.logic;

import java.util.List;

public class RuleConfig {
    private List<SinkRule> sinks;
    private List<String> sources; // Sources are still annotations for now

    public List<SinkRule> getSinks() {
        return sinks;
    }

    public void setSinks(List<SinkRule> sinks) {
        this.sinks = sinks;
    }

    public List<String> getSources() {
        return sources;
    }

    public void setSources(List<String> sources) {
        this.sources = sources;
    }
}
