package com.security.plugin;

import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.command.WriteCommandAction;
import com.intellij.openapi.fileEditor.FileEditorManager;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vfs.LocalFileSystem;
import com.intellij.openapi.vfs.VirtualFile;
import com.security.plugin.logic.TaintAnalyzer;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.progress.Task;
import org.jetbrains.annotations.NotNull;

import com.intellij.openapi.util.Computable;

public class TaintAnalysisAction extends AnAction {

    @Override
    public void actionPerformed(AnActionEvent e) {
        Project project = e.getProject();
        if (project == null) return;

        ProgressManager.getInstance().run(new Task.Backgroundable(project, "Running Taint Analysis", true) {
            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                TaintAnalyzer analyzer = new TaintAnalyzer(project);
                
                // Wrap PSI access in Read Action
                String report = ApplicationManager.getApplication().runReadAction((Computable<String>) () -> {
                    return analyzer.analyze(indicator);
                });

                if (indicator.isCanceled()) {
                     return;
                }

                String basePath = project.getBasePath();
                if (basePath != null) {
                    File resultFile = new File(basePath, "taint_analysis_result.txt");
                    try {
                        Files.write(resultFile.toPath(), report.getBytes(StandardCharsets.UTF_8));
                        
                        ApplicationManager.getApplication().invokeLater(() -> {
                            VirtualFile virtualFile = LocalFileSystem.getInstance().refreshAndFindFileByIoFile(resultFile);
                            if (virtualFile != null) {
                                FileEditorManager.getInstance(project).openFile(virtualFile, true);
                            }
                            Messages.showInfoMessage(project, "Analysis complete.\nResult saved to: " + resultFile.getAbsolutePath(), "Taint Analysis Result");
                        });
                        
                    } catch (IOException ex) {
                        ApplicationManager.getApplication().invokeLater(() -> {
                            Messages.showErrorDialog(project, "Failed to write result file: " + ex.getMessage(), "Error");
                        });
                    }
                } else {
                     ApplicationManager.getApplication().invokeLater(() -> {
                        Messages.showInfoMessage(project, report, "Taint Analysis Result (No Base Path)");
                     });
                }
            }
        });
    }
}
