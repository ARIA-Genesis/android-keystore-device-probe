package org.example.keystoreprobe

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

class MainActivity : Activity() {
    private lateinit var output: TextView
    private lateinit var runButton: Button
    private var latestReport: JSONObject? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }

        val title = TextView(this).apply {
            text = "Android Keystore Device Probe"
            textSize = 22f
        }
        val description = TextView(this).apply {
            text = "Creates a temporary synthetic AES-256-GCM key, checks its Android Keystore security level, and removes it."
            textSize = 15f
            setPadding(0, 16, 0, 20)
        }
        runButton = Button(this).apply {
            text = "Run device test"
            setOnClickListener { runProbe() }
        }
        val copyButton = Button(this).apply {
            text = "Copy JSON report"
            setOnClickListener { copyReport() }
        }
        output = TextView(this).apply {
            text = "No test has been run."
            textSize = 13f
            setTextIsSelectable(true)
            setPadding(0, 20, 0, 0)
        }

        root.addView(title)
        root.addView(description)
        root.addView(runButton)
        root.addView(copyButton)
        root.addView(output, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val scroll = ScrollView(this).apply { addView(root) }
        setContentView(scroll)
    }

    private fun runProbe() {
        runButton.isEnabled = false
        output.text = "Running diagnostic…"
        Thread {
            val result = DeviceKeySecurityProbe.run()
            runOnUiThread {
                latestReport = result
                output.text = result.toString(2)
                runButton.isEnabled = true
            }
        }.start()
    }

    private fun copyReport() {
        val report = latestReport ?: return
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Keystore probe report", report.toString(2)))
        output.text = report.toString(2) + "\n\nJSON report copied."
    }
}
