package com.security.plugin.logic;

import java.util.Objects;

public class SinkRule {
    private String className; // Fully qualified class name
    private String methodName;
    private String type = "Vulnerability"; // Default type

    public SinkRule() {}

    public SinkRule(String className, String methodName) {
        this(className, methodName, "Vulnerability");
    }

    public SinkRule(String className, String methodName, String type) {
        this.className = className;
        this.methodName = methodName;
        this.type = type;
    }

    public String getClassName() {
        return className;
    }

    public void setClassName(String className) {
        this.className = className;
    }

    public String getMethodName() {
        return methodName;
    }

    public void setMethodName(String methodName) {
        this.methodName = methodName;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    @Override
    public String toString() {
        return "[" + type + "] " + className + "#" + methodName;
    }
    
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SinkRule sinkRule = (SinkRule) o;
        return className.equals(sinkRule.className) && 
               methodName.equals(sinkRule.methodName) &&
               Objects.equals(type, sinkRule.type);
    }

    @Override
    public int hashCode() {
        return Objects.hash(className, methodName, type);
    }
}
