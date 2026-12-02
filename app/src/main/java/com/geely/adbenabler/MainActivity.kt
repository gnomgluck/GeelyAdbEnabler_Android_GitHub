package com.geely.adbenabler

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.net.NetworkInterface

class MainActivity : AppCompatActivity() {

    private lateinit var etTargetIp: EditText
    private lateinit var etMqttPort: EditText
    private lateinit var cbUseTls: CheckBox
    private lateinit var cbWatchMode: CheckBox
    private lateinit var etVin: EditText
    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var scrollLog: ScrollView
    private lateinit var btnStart: Button
    private lateinit var btnStop: Button

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            startBackendService()
        } else {
            AppState.log("[!] Разрешение VPN отклонено пользователем.")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        etTargetIp = findViewById(R.id.etTargetIp)
        etMqttPort = findViewById(R.id.etMqttPort)
        cbUseTls = findViewById(R.id.cbUseTls)
        cbWatchMode = findViewById(R.id.cbWatchMode)
        etVin = findViewById(R.id.etVin)
        tvStatus = findViewById(R.id.tvStatus)
        tvLog = findViewById(R.id.tvLog)
        scrollLog = findViewById(R.id.scrollLog)
        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)

        detectLocalIp()

        findViewById<Button>(R.id.btnRefreshIp).setOnClickListener { detectLocalIp() }

        findViewById<Button>(R.id.btnCopyVin).setOnClickListener {
            val v = etVin.text.toString().trim()
            if (v.isNotEmpty()) {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("VIN", v))
                Toast.makeText(this, "VIN скопирован: $v", Toast.LENGTH_SHORT).show()
            }
        }

        findViewById<Button>(R.id.btnClearLog).setOnClickListener {
            tvLog.text = ""
        }

        btnStart.setOnClickListener {
            AppState.targetIp = etTargetIp.text.toString().trim()
            AppState.mqttPort = etMqttPort.text.toString().trim().toIntOrNull() ?: 8883
            AppState.useTls = cbUseTls.isChecked
            AppState.watchMode = cbWatchMode.isChecked
            AppState.manualVin = etVin.text.toString().trim().uppercase()

            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnLauncher.launch(prepareIntent)
            } else {
                startBackendService()
            }
        }

        btnStop.setOnClickListener {
            val stopIntent = Intent(this, DnsVpnService::class.java).apply {
                action = DnsVpnService.ACTION_STOP
            }
            startService(stopIntent)
        }

        observeState()
    }

    private fun startBackendService() {
        val intent = Intent(this, DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_START
        }
        startForegroundService(intent)
    }

    private fun detectLocalIp() {
        var foundIp = "192.168.43.1"
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            for (intf in interfaces) {
                if (!intf.isUp || intf.isLoopback) continue
                for (addr in intf.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.43.") || ip.startsWith("192.168.137.")) {
                            foundIp = ip
                            break
                        }
                        foundIp = ip
                    }
                }
            }
        } catch (_: Exception) {
        }
        etTargetIp.setText(foundIp)
        AppState.log("Локальный IP устройства: $foundIp")
    }

    private fun observeState() {
        lifecycleScope.launch {
            AppState.logs.collect { line ->
                tvLog.append("$line\n")
                scrollLog.post { scrollLog.fullScroll(View.FOCUS_DOWN) }
            }
        }
        lifecycleScope.launch {
            AppState.statusText.collect { st ->
                tvStatus.text = st
            }
        }
        lifecycleScope.launch {
            AppState.detectedVin.collect { vin ->
                if (vin.isNotEmpty() && etVin.text.toString() != vin) {
                    etVin.setText(vin)
                }
            }
        }
        lifecycleScope.launch {
            AppState.isRunning.collect { running ->
                btnStart.isEnabled = !running
                btnStop.isEnabled = running
            }
        }
    }
}
