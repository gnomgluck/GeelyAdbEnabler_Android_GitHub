package com.geely.adbenabler

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.UUID
import javax.net.ssl.SSLServerSocket

class MqttBrokerEngine(private val scope: CoroutineScope) {
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    fun start(port: Int, useTls: Boolean) {
        stop()
        acceptJob = scope.launch(Dispatchers.IO) {
            try {
                val srv = if (useTls) {
                    val sslCtx = TlsCertGenerator.createServerSslContext()
                    val s = sslCtx.serverSocketFactory.createServerSocket() as SSLServerSocket
                    s.reuseAddress = true
                    s.bind(InetSocketAddress("0.0.0.0", port))
                    s.needClientAuth = false
                    AppState.log("[TLS] Временный X.509 сертификат сгенерирован")
                    s
                } else {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress("0.0.0.0", port))
                    }
                }
                serverSocket = srv
                AppState.log("[MQTT] Брокер слушает 0.0.0.0:$port (TLS=$useTls)")
                AppState.setStatus("Ожидание подключения ГУ на порту $port...")

                while (isActive && !srv.isClosed) {
                    val client = srv.accept()
                    launch(Dispatchers.IO) {
                        handleClient(client)
                    }
                }
            } catch (e: Exception) {
                if (AppState.isRunning.value) {
                    AppState.log("[MQTT ERROR] ${e.message}")
                    AppState.setStatus("Ошибка MQTT: ${e.message}")
                }
            }
        }
    }

    fun stop() {
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        acceptJob?.cancel()
        acceptJob = null
    }

    private fun handleClient(socket: Socket) {
        val peer = "${socket.inetAddress.hostAddress}:${socket.port}"
        AppState.log("[MQTT] Подключилось ГУ: $peer")
        AppState.setStatus("Подключено ГУ: $peer")

        var vin: String? = AppState.manualVin.takeIf { it.isNotBlank() }
        var authed = false
        val cmdSent = mutableSetOf<String>()
        val pendingTopics = mutableListOf<String>()
        var outPid = 0

        try {
            socket.soTimeout = 180_000
            val input = DataInputStream(socket.getInputStream())
            val output = DataOutputStream(socket.getOutputStream())

            fun publishQos1(topic: String, payload: ByteArray) {
                outPid = (outPid % 60000) + 1
                val topicBytes = topic.toByteArray(Charsets.UTF_8)
                val body = ByteArrayOutputStream()
                body.write((topicBytes.size shr 8) and 0xFF)
                body.write(topicBytes.size and 0xFF)
                body.write(topicBytes)
                body.write((outPid shr 8) and 0xFF)
                body.write(outPid and 0xFF)
                body.write(payload)

                val bodyBytes = body.toByteArray()
                synchronized(output) {
                    output.write(0x32)
                    writeRemainingLength(output, bodyBytes.size)
                    output.write(bodyBytes)
                    output.flush()
                }
            }

            fun sendAdbCommand(topic: String) {
                if (AppState.watchMode || cmdSent.contains(topic)) return
                cmdSent.add(topic)
                val (payload, msgId) = buildAdbPayload()
                publishQos1(topic, payload)
                AppState.setStatus("Команда ADBSwitch отправлена ($msgId)")
                AppState.log("[MQTT >] Отправлена команда ADBSwitch=ON в $topic")
            }

            while (AppState.isRunning.value && !socket.isClosed) {
                val first = input.readUnsignedByte()
                val msgType = (first shr 4) and 0x0F
                val flags = first and 0x0F
                val remLen = readRemainingLength(input)
                val data = ByteArray(remLen)
                if (remLen > 0) input.readFully(data)

                when (msgType) {
                    1 -> { // CONNECT
                        val buf = ByteBuffer.wrap(data)
                        val pLen = buf.short.toInt() and 0xFFFF
                        buf.position(buf.position() + pLen + 4)
                        val cidLen = buf.short.toInt() and 0xFFFF
                        val cidBytes = ByteArray(cidLen)
                        buf.get(cidBytes)
                        val clientId = String(cidBytes, Charsets.UTF_8)
                        AppState.log("[MQTT] CONNECT client_id=$clientId")

                        val prefix = "znzc-ihupush-"
                        if (clientId.startsWith(prefix)) {
                            val rest = clientId.removePrefix(prefix)
                            val dash = rest.lastIndexOf('-')
                            if (dash > 0 && rest.length - dash - 1 == 24) {
                                val detected = rest.substring(0, dash)
                                if (vin == null) vin = detected
                                AppState.setVin(detected, "CONNECT")
                            }
                        }
                        synchronized(output) {
                            output.write(byteArrayOf(0x20, 0x02, 0x00, 0x00))
                            output.flush()
                        }
                    }

                    8 -> { // SUBSCRIBE
                        val buf = ByteBuffer.wrap(data)
                        val pid = buf.short.toInt() and 0xFFFF
                        val topics = mutableListOf<String>()
                        while (buf.hasRemaining()) {
                            val tl = buf.short.toInt() and 0xFFFF
                            val tb = ByteArray(tl)
                            buf.get(tb)
                            val topic = String(tb, Charsets.UTF_8)
                            buf.get()
                            topics.add(topic)
                            AppState.log("[MQTT] SUBSCRIBE $topic")
                            val tv = extractOneosVin(topic)
                            if (tv != null) {
                                if (vin == null) vin = tv
                                AppState.setVin(tv, "SUBSCRIBE")
                            }
                        }
                        val subackBody = ByteArray(2 + topics.size)
                        subackBody[0] = ((pid shr 8) and 0xFF).toByte()
                        subackBody[1] = (pid and 0xFF).toByte()
                        for (i in topics.indices) subackBody[2 + i] = 0x01
                        synchronized(output) {
                            output.write(0x90)
                            writeRemainingLength(output, subackBody.size)
                            output.write(subackBody)
                            output.flush()
                        }
                        for (t in topics) {
                            if (extractOneosVin(t) != null) {
                                if (authed) sendAdbCommand(t)
                                else pendingTopics.add(t)
                            }
                        }
                    }

                    3 -> { // PUBLISH
                        val qos = (flags shr 1) and 0x03
                        val buf = ByteBuffer.wrap(data)
                        val tl = buf.short.toInt() and 0xFFFF
                        val tb = ByteArray(tl)
                        buf.get(tb)
                        val topic = String(tb, Charsets.UTF_8)
                        var pid = 0
                        if (qos > 0) pid = buf.short.toInt() and 0xFFFF
                        val payload = ByteArray(buf.remaining())
                        buf.get(payload)

                        if (qos == 1) {
                            synchronized(output) {
                                output.write(byteArrayOf(0x40, 0x02, ((pid shr 8) and 0xFF).toByte(), (pid and 0xFF).toByte()))
                                output.flush()
                            }
                        }

                        val parts = topic.split("/")
                        if (parts.size >= 3 && parts[0] == "tspComm") {
                            val tspId = parts[1]
                            val serial = extractPbSerialNo(payload)
                            when (topic) {
                                "tspComm/$tspId/account/register" -> {
                                    AppState.log("[AUTH] REGISTER serial=$serial")
                                    if (serial != null) {
                                        publishQos1("tspComm/$tspId/downlink/register", pbString(1, serial) + pbString(4, "brokertoken"))
                                    }
                                }
                                "tspComm/$tspId/account/auth" -> {
                                    AppState.log("[AUTH] AUTH serial=$serial -> OK")
                                    if (serial != null) {
                                        publishQos1("tspComm/$tspId/downlink/auth", pbString(1, serial))
                                        authed = true
                                        for (pt in pendingTopics) sendAdbCommand(pt)
                                        if (AppState.manualVin.isNotBlank()) {
                                            sendAdbCommand("oneos/${AppState.manualVin}/push/command")
                                        }
                                    }
                                }
                                "tspComm/$tspId/heartbeat" -> {
                                    if (serial != null) {
                                        publishQos1("tspComm/$tspId/downlink/heartbeat", pbString(1, serial))
                                    }
                                }
                            }
                        } else {
                            processJsonUplink(topic, payload)
                        }
                    }

                    12 -> { // PINGREQ
                        synchronized(output) {
                            output.write(byteArrayOf(0xD0.toByte(), 0x00))
                            output.flush()
                        }
                    }

                    14 -> { // DISCONNECT
                        AppState.log("[MQTT] DISCONNECT от $peer")
                        break
                    }
                }
            }
        } catch (e: Exception) {
            AppState.log("[MQTT] Соединение завершено ($peer): ${e.message}")
        } finally {
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun processJsonUplink(topic: String, payload: ByteArray) {
        val text = String(payload, Charsets.UTF_8)
        try {
            val obj = JSONObject(text)
            val body = obj.optJSONObject("body") ?: obj
            val code = body.optString("code", "")
            val item = body.optString("configItemCode", "")
            val msg = body.optString("message", "")
            val v = body.optString("vin", "")
            if (v.isNotBlank()) AppState.setVin(v, "JSON")

            if (code.isNotBlank() || item.isNotBlank()) {
                AppState.log("[MQTT <] STATUS code=$code item=$item msg=$msg")
                if (code == "execSuccess" && item == "ADBSwitch") {
                    AppState.setStatus("УСПЕХ! ADBSwitch=ON применён. Перезагрузите ГУ!")
                } else if (code == "execFail") {
                    AppState.setStatus("Отказ ГУ: $msg")
                }
            }
        } catch (_: Exception) {
            AppState.log("[MQTT <] $topic (${payload.size}B)")
        }
    }

    private fun extractOneosVin(topic: String): String? {
        val p = topic.split("/")
        return if (p.size == 4 && p[0] == "oneos" && p[2] == "push" && (p[3] == "command" || p[3] == "message")) p[1] else null
    }

    private fun buildAdbPayload(): Pair<ByteArray, String> {
        val nowSec = System.currentTimeMillis() / 1000L
        val msgId = "adb_$nowSec"
        val bodyObj = JSONObject().apply {
            put("type", "Sys_Config_change")
            put("expiration", 9999999999999L)
            put("configLevel", "system")
            put("configItemCode", "ADBSwitch")
            put("configItemValue", "ON")
            put("messageId", msgId)
        }
        val bodyJson = bodyObj.toString()
        val md5 = MessageDigest.getInstance("MD5")
            .digest((bodyJson + "ihu-push-service").toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }

        val serialNo = "adb" + UUID.randomUUID().toString().replace("-", "")
        val headerObj = JSONObject().apply {
            put("serialNo", serialNo)
            put("channel", "push")
            put("checkSum", md5)
            put("action", "com.geely.systemmonitor")
            put("type", "Sys_Config_change")
            put("traceId", "trace_$nowSec")
            put("tid", System.currentTimeMillis())
            put("version", "1.0")
        }
        val fullObj = JSONObject().apply {
            put("header", headerObj)
            put("body", bodyObj)
        }
        return fullObj.toString().toByteArray(Charsets.UTF_8) to msgId
    }

    private fun readRemainingLength(input: DataInputStream): Int {
        var multiplier = 1
        var value = 0
        while (true) {
            val b = input.readUnsignedByte()
            value += (b and 0x7F) * multiplier
            if ((b and 0x80) == 0) break
            multiplier *= 128
        }
        return value
    }

    private fun writeRemainingLength(out: DataOutputStream, len: Int) {
        var x = len
        do {
            var digit = x % 128
            x /= 128
            if (x > 0) digit = digit or 0x80
            out.write(digit)
        } while (x > 0)
    }

    private fun pbVarint(v: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var n = v
        while (true) {
            val b = n and 0x7F
            n = n ushr 7
            out.write(if (n != 0) (b or 0x80) else b)
            if (n == 0) return out.toByteArray()
        }
    }

    private fun pbString(field: Int, s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        return pbVarint((field shl 3) or 2) + pbVarint(b.size) + b
    }

    private fun extractPbSerialNo(data: ByteArray): String? {
        var i = 0
        while (i < data.size) {
            var tag = 0
            var shift = 0
            while (i < data.size) {
                val b = data[i++].toInt() and 0xFF
                tag = tag or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) break
                shift += 7
            }
            val field = tag ushr 3
            val wt = tag and 7
            if (wt == 0) {
                while (i < data.size && (data[i++].toInt() and 0x80) != 0) {}
            } else if (wt == 2) {
                var len = 0
                var s2 = 0
                while (i < data.size) {
                    val b = data[i++].toInt() and 0xFF
                    len = len or ((b and 0x7F) shl s2)
                    if ((b and 0x80) == 0) break
                    s2 += 7
                }
                if (i + len > data.size) break
                if (field == 4) return String(data, i, len, Charsets.UTF_8)
                i += len
            } else if (wt == 1) {
                i += 8
            } else if (wt == 5) {
                i += 4
            } else break
        }
        return null
    }
}
