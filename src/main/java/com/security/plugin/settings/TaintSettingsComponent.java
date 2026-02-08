package com.security.plugin.settings;

import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.components.JBTextArea;
import com.intellij.util.ui.FormBuilder;

import javax.swing.*;
import java.awt.*;

public class TaintSettingsComponent {

    private final JPanel mainPanel;
    private final JBTextArea jsonArea = new JBTextArea(20, 60);
    private final JComboBox<String> modeComboBox = new JComboBox<>(new String[]{"SINK_ONLY", "SOURCE_TO_SINK"});

    public TaintSettingsComponent() {
        jsonArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        
        mainPanel = FormBuilder.createFormBuilder()
                .addLabeledComponent(new JBLabel("Analysis Mode:"), modeComboBox, 1, false)
                .addSeparator()
                .addComponent(new JBLabel("Rules Configuration (JSON):"))
                .addComponent(new JLabel("Format: { \"sinks\": [{\"className\":\"...\", \"methodName\":\"...\", \"type\":\"RCE\"}], \"sources\": [\"...\"] }"))
                .addComponentFillVertically(new JBScrollPane(jsonArea), 0)
                .getPanel();
    }

    public JPanel getPanel() {
        return mainPanel;
    }

    public JComponent getPreferredFocusedComponent() {
        return jsonArea;
    }

    public String getJsonConfig() {
        return jsonArea.getText();
    }

    public void setJsonConfig(String config) {
        jsonArea.setText(config);
    }

    public String getAnalysisMode() {
        return (String) modeComboBox.getSelectedItem();
    }

    public void setAnalysisMode(String mode) {
        modeComboBox.setSelectedItem(mode);
    }
}
