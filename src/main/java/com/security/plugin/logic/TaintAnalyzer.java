package com.security.plugin.logic;

import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.project.Project;
import com.intellij.psi.*;
import com.intellij.psi.search.GlobalSearchScope;
import com.intellij.psi.search.searches.ReferencesSearch;
import com.intellij.util.Query;
import com.security.plugin.settings.TaintSettingsState;

import java.util.*;

public class TaintAnalyzer {
    private final Project project;
    private final Map<String, Set<String>> detectedChainsByType = new HashMap<>();
    private static final int MAX_DEPTH = 10;

    public TaintAnalyzer(Project project) {
        this.project = project;
    }

    public String analyze(ProgressIndicator indicator) {
        detectedChainsByType.clear();
        StringBuilder report = new StringBuilder("Analysis Results:\n");

        TaintSettingsState settings = TaintSettingsState.getInstance();
        
        if (settings != null && !settings.sinks.isEmpty()) {
            boolean sourceToSink = "SOURCE_TO_SINK".equals(settings.analysisMode);
            List<String> sources = settings.sources;
            
            int totalSinks = settings.sinks.size();
            int currentSinkIndex = 0;

            for (SinkRule rule : settings.sinks) {
                if (indicator != null) {
                    if (indicator.isCanceled()) {
                        return "Analysis canceled by user.";
                    }
                    indicator.setText("Analyzing sink: " + rule.getClassName() + "." + rule.getMethodName());
                    indicator.setFraction((double) currentSinkIndex / totalSinks);
                }
                
                analyzeSink(rule, sourceToSink, sources);
                currentSinkIndex++;
            }
        }

        if (detectedChainsByType.isEmpty()) {
            report.append("No vulnerabilities found.");
        } else {
            for (Map.Entry<String, Set<String>> entry : detectedChainsByType.entrySet()) {
                String type = entry.getKey();
                Set<String> chains = entry.getValue();
                
                report.append("\n=== ").append(type).append(" ===\n");
                for (String chain : chains) {
                    report.append(chain).append("\n");
                }
            }
        }
        
        return report.toString();
    }

    private void analyzeSink(SinkRule rule, boolean sourceToSink, List<String> sources) {
        String className = rule.getClassName();
        String methodName = rule.getMethodName();
        String type = rule.getType();
        
        JavaPsiFacade javaPsiFacade = JavaPsiFacade.getInstance(project);
        GlobalSearchScope scope = GlobalSearchScope.allScope(project);

        PsiClass psiClass = javaPsiFacade.findClass(className, scope);
        if (psiClass == null) {
            return;
        }

        PsiMethod[] methods = psiClass.findMethodsByName(methodName, false);
        for (PsiMethod method : methods) {
            if (sourceToSink) {
                 LinkedList<String> chain = new LinkedList<>();
                 chain.add(className + "." + methodName);
                 traceBack(method, chain, new HashSet<>(), 0, sources, type);
            } else {
                findDirectCallers(method, className, methodName, type);
            }
        }
    }

    private void findDirectCallers(PsiMethod method, String className, String methodName, String type) {
        Query<PsiReference> search = ReferencesSearch.search(method, GlobalSearchScope.projectScope(project));
        for (PsiReference ref : search) {
            PsiElement element = ref.getElement();
            PsiMethod callerMethod = getContainingMethod(element);
            
            if (callerMethod != null) {
                String callerName = getMethodSignature(callerMethod);
                String sinkName = className + "." + methodName;
                String chain = callerName + " -> " + sinkName;
                addChain(type, chain);
            }
        }
    }

    private void traceBack(PsiMethod currentMethod, LinkedList<String> currentChain, Set<PsiMethod> pathVisited, int depth, List<String> sources, String type) {
        if (depth > MAX_DEPTH) return;

        Query<PsiReference> search = ReferencesSearch.search(currentMethod, GlobalSearchScope.projectScope(project));
        for (PsiReference ref : search) {
             PsiElement element = ref.getElement();
             PsiMethod caller = getContainingMethod(element);
             if (caller == null) continue;
             
             if (pathVisited.contains(caller)) continue;
             
             String callerName = getMethodSignature(caller);
             currentChain.addFirst(callerName);
             pathVisited.add(caller);
             
             if (isSource(caller, sources)) {
                 addChain(type, String.join(" -> ", currentChain));
             } else {
                 traceBack(caller, currentChain, pathVisited, depth + 1, sources, type);
             }
             
             pathVisited.remove(caller);
             currentChain.removeFirst();
        }
    }
    
    private void addChain(String type, String chain) {
        detectedChainsByType.computeIfAbsent(type, k -> new HashSet<>()).add(chain);
    }

    private boolean isSource(PsiMethod method, List<String> sources) {
        if (sources == null || sources.isEmpty()) return false;
        
        PsiAnnotation[] annotations = method.getAnnotations();
        for (PsiAnnotation annotation : annotations) {
            if (annotation.getQualifiedName() != null && sources.contains(annotation.getQualifiedName())) {
                return true;
            }
        }
        return false;
    }
    
    private String getMethodSignature(PsiMethod method) {
        PsiClass containingClass = method.getContainingClass();
        return (containingClass != null ? containingClass.getQualifiedName() : "") + "." + method.getName();
    }

    private PsiMethod getContainingMethod(PsiElement element) {
        while (element != null) {
            if (element instanceof PsiMethod) {
                return (PsiMethod) element;
            }
            element = element.getParent();
        }
        return null;
    }
}
