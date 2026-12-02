package com.geely.adbenabler

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object AppState {
    val logs = MutableSharedFlow<String>(extraBufferCapacity = 256)
    val detectedVin = MutableStateFlow("")
    val statusText = MutableStateFlow("Статус: Остановлен")
    val isRunning = MutableStateFlow(false)

    var targetIp: String = "192.168.43.1"
    var mqttPort: Int = 8883
    var useTls: Boolean = true
    var watchMode: Boolean = false
    var manualVin: String = ""

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun log(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg"
        logs.tryEmit(line)
    }

    fun setStatus(status: String) {
        statusText.value = "Статус: $status"
    }

    fun setVin(vin: String, source: String) {
        if (vin.isNotBlank()) {
            detectedVin.value = vin
            log("[VIN] Определён ($source): $vin")
        }
    }
}
