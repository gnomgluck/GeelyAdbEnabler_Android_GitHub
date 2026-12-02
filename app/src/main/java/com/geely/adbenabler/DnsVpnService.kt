package com.geely.adbenabler

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

class DnsVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.geely.adbenabler.START"
        const val ACTION_STOP = "com.geely.adbenabler.STOP"
        private const val CHANNEL_ID = "geely_adb_vpn"
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var dnsJob: Job? = null
    private lateinit var mqttBroker: MqttBrokerEngine

    override fun onCreate() {
        super.onCreate()
        mqttBroker = MqttBrokerEngine(serviceScope)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopAll()
            return START_NOT_STICKY
        }

        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Geely ADB Enabler")
            .setContentText("DNS-прокси и MQTT-брокер активны")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        startForeground(101, notif)

        AppState.isRunning.value = true
        mqttBroker.start(AppState.mqttPort, AppState.useTls)
        startVpnDnsInterceptor()
        return START_STICKY
    }

    private fun startVpnDnsInterceptor() {
        try {
            val builder = Builder()
                .setSession("GeelyAdbDns")
                .addAddress("10.255.255.1", 30)
                .addDnsServer("10.255.255.2")
                .addRoute("10.255.255.2", 32)
                .setBlocking(true)

            vpnInterface = builder.establish()
            val pfd = vpnInterface ?: return
            AppState.log("[DNS] VPN-интерфейс поднят (10.255.255.1)")

            dnsJob = serviceScope.launch {
                val input = FileInputStream(pfd.fileDescriptor)
                val output = FileOutputStream(pfd.fileDescriptor)
                val packet = ByteArray(32767)

                while (isActive) {
                    val len = input.read(packet)
                    if (len <= 0) continue
                    handleIpPacket(packet, len, output)
                }
            }
        } catch (e: Exception) {
            AppState.log("[DNS VPN ERROR] ${e.message}")
        }
    }

    private fun handleIpPacket(pkt: ByteArray, len: Int, out: FileOutputStream) {
        if (len < 28) return
        val version = (pkt[0].toInt() shr 4) and 0x0F
        if (version != 4) return
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val proto = pkt[9].toInt() and 0xFF
        if (proto != 17 || len < ihl + 8) return

        val srcPort = ((pkt[ihl].toInt() and 0xFF) shl 8) or (pkt[ihl + 1].toInt() and 0xFF)
        val dstPort = ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val dnsOffset = ihl + 8
        val dnsLen = len - dnsOffset
        if (dnsLen < 12) return
        val dnsQuery = pkt.copyOfRange(dnsOffset, len)

        val qName = parseDnsName(dnsQuery, 12)?.lowercase() ?: return
        val dnsResp: ByteArray? = if (TlsCertGenerator.REDIRECT_HOSTS.contains(qName)) {
            AppState.log("[DNS] REDIRECT $qName -> ${AppState.targetIp}")
            buildSpoofedDnsResponse(dnsQuery, AppState.targetIp)
        } else {
            forwardUpstreamDns(dnsQuery)
        }

        if (dnsResp != null) {
            val ipResp = wrapUdpIpv4(
                srcIp = pkt.copyOfRange(16, 20),
                dstIp = pkt.copyOfRange(12, 16),
                srcPort = 53,
                dstPort = srcPort,
                payload = dnsResp
            )
            synchronized(out) {
                out.write(ipResp)
            }
        }
    }

    private fun parseDnsName(data: ByteArray, start: Int): String? {
        var idx = start
        val labels = mutableListOf<String>()
        while (idx < data.size) {
            val l = data[idx].toInt() and 0xFF
            if (l == 0) break
            if ((l and 0xC0) == 0xC0) break
            idx++
            if (idx + l > data.size) return null
            labels.add(String(data, idx, l, Charsets.US_ASCII))
            idx += l
        }
        return labels.joinToString(".")
    }

    private fun buildSpoofedDnsResponse(query: ByteArray, targetIp: String): ByteArray {
        var idx = 12
        while (idx < query.size && query[idx].toInt() != 0) {
            idx += (query[idx].toInt() and 0xFF) + 1
        }
        val qEnd = idx + 5
        if (qEnd > query.size) return query
        val qType = ((query[idx + 1].toInt() and 0xFF) shl 8) or (query[idx + 2].toInt() and 0xFF)

        val out = ByteArrayOutputStream()
        out.write(query, 0, 2)
        if (qType == 1) {
            out.write(byteArrayOf(0x85.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
            out.write(query, 12, qEnd - 12)
            out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04))
            out.write(InetAddress.getByName(targetIp).address)
        } else {
            out.write(byteArrayOf(0x85.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
            out.write(query, 12, qEnd - 12)
        }
        return out.toByteArray()
    }

    private fun forwardUpstreamDns(query: ByteArray): ByteArray? {
        return try {
            DatagramSocket().use { sock ->
                protect(sock)
                sock.soTimeout = 2500
                sock.send(DatagramPacket(query, query.size, InetAddress.getByName("1.1.1.1"), 53))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                buf.copyOf(resp.length)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun wrapUdpIpv4(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val totalLen = 20 + 8 + payload.size
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        buf.put(srcIp)
        buf.put(dstIp)

        val arr = buf.array()
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        buf.putShort(10, sum.inv().toShort())

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((8 + payload.size).toShort())
        buf.putShort(0)
        buf.put(payload)
        return arr
    }

    private fun stopAll() {
        AppState.isRunning.value = false
        dnsJob?.cancel()
        mqttBroker.stop()
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        AppState.setStatus("Остановлен")
        AppState.log("Сервер остановлен.")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopAll()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "Geely ADB Service", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }
}
