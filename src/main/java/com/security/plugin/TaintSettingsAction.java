package com.security.plugin;

import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.options.ShowSettingsUtil;
import com.intellij.openapi.project.Project;
import com.security.plugin.settings.TaintSettingsConfigurable;

public class TaintSettingsAction extends AnAction {

    @Override
    public void actionPerformed(AnActionEvent e) {
        Project project = e.getProject();
        if (project == null) return;

        ShowSettingsUtil.getInstance().showSettingsDialog(project, TaintSettingsConfigurable.class);
    }
}
