package com.fingerkey.app

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.io.InputStream
import java.io.OutputStream
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {

    private class Link(val socket: BluetoothSocket, val input: InputStream, val output: OutputStream) {
        fun close() {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    private lateinit var spinner: Spinner
    private lateinit var codeInput: EditText
    private lateinit var status: TextView
    private var devices: List<BluetoothDevice> = emptyList()
    @Volatile private var busy = false
    private val prefs by lazy { getSharedPreferences("fingerkey", MODE_PRIVATE) }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(20))
        }

        root.addView(TextView(this).apply {
            text = "FingerKey"
            textSize = 26f
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "افتح اللاب ببصمة الموبايل عن طريق البلوتوث"
            textSize = 15f
            setPadding(0, dp(4), 0, dp(20))
        })

        root.addView(label("1) اللاب (لازم يكون مقترن بالبلوتوث من إعدادات الموبايل)"))
        spinner = Spinner(this)
        root.addView(spinner)
        root.addView(Button(this).apply {
            text = "تحديث قائمة الأجهزة"
            setOnClickListener { loadDevices() }
        })

        root.addView(label("2) الربط (مرة واحدة بس): اكتب الكود الظاهر على اللاب"))
        codeInput = EditText(this).apply {
            hint = "الكود (6 أرقام)"
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(6))
            gravity = Gravity.CENTER
            textSize = 22f
        }
        root.addView(codeInput)
        root.addView(Button(this).apply {
            text = "اربط الموبايل باللاب"
            setOnClickListener { enroll() }
        })

        root.addView(label("3) الفتح"))
        root.addView(Button(this).apply {
            text = "افتح اللاب"
            textSize = 20f
            setOnClickListener { unlock() }
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(80)))

        status = TextView(this).apply {
            textSize = 16f
            setPadding(0, dp(20), 0, 0)
        }
        root.addView(status)

        setContentView(ScrollView(this).apply { addView(root) })
        loadDevices()
    }

    private fun label(t: String) = TextView(this).apply {
        text = t
        textSize = 14f
        setTypeface(typeface, Typeface.BOLD)
        setPadding(0, dp(18), 0, dp(6))
    }

    private fun say(msg: String) = runOnUiThread { status.text = msg }

    private fun startBusy(): Boolean {
        if (busy) return false
        busy = true
        return true
    }

    private fun endBusy() {
        busy = false
    }

    // ------------------------------------------------------------ bluetooth / permissions
    private fun hasBtPermission() =
        Build.VERSION.SDK_INT < 31 ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) ==
            PackageManager.PERMISSION_GRANTED

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (hasBtPermission()) loadDevices() else say("لازم توافق على إذن البلوتوث عشان التطبيق يشتغل")
    }

    @SuppressLint("MissingPermission")
    private fun loadDevices() {
        if (!hasBtPermission()) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.BLUETOOTH_CONNECT), 1)
            return
        }
        val adapter = (getSystemService(BLUETOOTH_SERVICE) as BluetoothManager).adapter
        if (adapter == null || !adapter.isEnabled) {
            say("شغّل البلوتوث الأول وبعدين اضغط تحديث")
            return
        }
        devices = adapter.bondedDevices.sortedBy { it.name ?: "" }
        val names = devices.map { (it.name ?: "؟") + "  (" + it.address + ")" }
        spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, names)
        val saved = prefs.getString("device", null)
        val idx = devices.indexOfFirst { it.address == saved }
        if (idx >= 0) spinner.setSelection(idx)
        if (devices.isEmpty()) say("مفيش أجهزة مقترنة. اقترن باللاب من إعدادات البلوتوث الأول")
    }

    private fun selectedDevice(): BluetoothDevice? {
        val i = spinner.selectedItemPosition
        return if (i in devices.indices) devices[i] else null
    }

    @SuppressLint("MissingPermission")
    private fun connect(dev: BluetoothDevice): Link {
        val s = dev.createRfcommSocketToServiceRecord(Proto.SERVICE_UUID)
        try {
            s.connect()
        } catch (e: Exception) {
            try {
                s.close()
            } catch (_: Exception) {
            }
            throw e
        }
        return Link(s, s.inputStream, s.outputStream)
    }

    // ------------------------------------------------------------ enroll
    private fun enroll() {
        val dev = selectedDevice()
        if (dev == null) {
            say("اختار اللاب من القايمة الأول")
            return
        }
        val code = codeInput.text.toString().trim()
        if (code.length != 6) {
            say("اكتب الكود المكون من 6 أرقام اللي ظاهر على اللاب")
            return
        }
        if (!startBusy()) return
        thread {
            var link: Link? = null
            try {
                say("بيجهّز المفتاح...")
                Keys.createKey()
                val pub = Keys.publicKeyEncoded()
                say("بيتصل باللاب...")
                val l = connect(dev)
                link = l
                Proto.writeFrame(l.output, Proto.ENROLL_REQ, code.toByteArray(Charsets.US_ASCII) + pub)
                val (type, _) = Proto.readFrame(l.input)
                if (type == Proto.ENROLL_OK) {
                    prefs.edit().putString("device", dev.address).apply()
                    say("تم الربط ✅ دلوقتي تقدر تستخدم «افتح اللاب»")
                } else {
                    Keys.delete()
                    say("اللاب رفض الربط ❌ تأكد من الكود وجرّب تاني")
                }
            } catch (e: Exception) {
                Keys.delete()
                say("فشل الربط: ${e.message}")
            } finally {
                link?.close()
                endBusy()
            }
        }
    }

    // ------------------------------------------------------------ unlock
    private fun unlock() {
        val dev = selectedDevice()
        if (dev == null) {
            say("اختار اللاب من القايمة الأول")
            return
        }
        if (!Keys.hasKey()) {
            say("لازم تعمل الربط الأول (الخطوة 2)")
            return
        }
        val can = BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (can != BiometricManager.BIOMETRIC_SUCCESS) {
            say("مفيش بصمة مسجلة على الموبايل أو مش مدعومة")
            return
        }
        if (!startBusy()) return
        thread {
            var link: Link? = null
            try {
                say("بيتصل باللاب... (لازم شاشة الدخول تكون ظاهرة)")
                val l = connect(dev)
                link = l
                val (type, challenge) = Proto.readFrame(l.input)
                if (type != Proto.CHALLENGE || challenge.size != 32) {
                    throw IllegalStateException("رد غير متوقع من اللاب")
                }
                runOnUiThread { askFingerprint(challenge, l) }
            } catch (e: Exception) {
                link?.close()
                say("فشل الاتصال: ${e.message}")
                endBusy()
            }
        }
    }

    private fun askFingerprint(challenge: ByteArray, link: Link) {
        val sig = try {
            Keys.newSignature()
        } catch (e: KeyPermanentlyInvalidatedException) {
            Keys.delete()
            link.close()
            say("البصمات على الموبايل اتغيرت. اعمل الربط من جديد")
            endBusy()
            return
        } catch (e: Exception) {
            link.close()
            say("مشكلة في المفتاح: ${e.message}")
            endBusy()
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val s = result.cryptoObject?.signature
                    if (s == null) {
                        link.close()
                        say("حصل خطأ في التوقيع")
                        endBusy()
                        return
                    }
                    thread { finishUnlock(s, challenge, link) }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    link.close()
                    say("اتلغت العملية: $errString")
                    endBusy()
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("فتح اللاب")
            .setSubtitle("المس حساس البصمة")
            .setNegativeButtonText("إلغاء")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        say("المس حساس البصمة...")
        prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
    }

    private fun finishUnlock(sig: java.security.Signature, challenge: ByteArray, link: Link) {
        try {
            sig.update(Proto.SIGN_PREFIX)
            sig.update(challenge)
            val der = sig.sign()
            Proto.writeFrame(link.output, Proto.RESPONSE, der)
            val (type, p) = Proto.readFrame(link.input)
            if (type == Proto.RESULT && p.isNotEmpty() && p[0].toInt() == 1) {
                say("تمام ✅ اللاب بيفتح...")
            } else {
                say("اللاب رفض التوقيع ❌ جرّب تعمل الربط من جديد")
            }
        } catch (e: Exception) {
            say("فشل: ${e.message}")
        } finally {
            link.close()
            endBusy()
        }
    }
}
