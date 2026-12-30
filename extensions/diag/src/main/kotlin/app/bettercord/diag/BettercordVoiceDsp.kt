package app.bettercord.diag

import android.content.Context
import android.media.audiofx.BassBoost
import android.media.audiofx.Equalizer

/**
 * BettercordVoiceDsp: opt-in Beta voice preset & EQ profile controller.
 * Stores active preset/pitch parameters and attaches lightweight Equalizer/BassBoost
 * effects when a valid Android audio session ID is supplied.
 *
 * NOTE: Live microphone PCM pitch-shifting inside WebRTC requires a native
 * AudioDeviceModule hook in libwebrtc; this helper cleanly manages preset state
 * and Android AudioEffect profiles without crashing or faking mic capture.
 */
object BettercordVoiceDsp {
    private const val PREFS_NAME = "bettercord_voice_dsp"
    private const val KEY_PRESET = "preset"
    private const val KEY_PITCH = "pitch"
    private const val KEY_BASS = "bass"
    private const val KEY_BANDS = "bands_csv"
    private const val KEY_ENABLED = "enabled"

    private var eq: Equalizer? = null
    private var bass: BassBoost? = null

    fun setConfig(context: Context, enabled: Boolean, preset: String, pitch: Double) {
        setConfigFull(context, enabled, preset, pitch, -1, "")
    }

    fun setConfigFull(context: Context, enabled: Boolean, preset: String, pitch: Double, bassStrength: Int, bandsCsv: String) {
        val safePitch = Math.max(0.5, Math.min(1.8, pitch))
        val safePreset = when (preset) {
            "deep", "chipmunk", "robot", "radio", "studio", "podcaster", "lofi", "megaphone", "cave", "bright", "custom" -> preset
            else -> "off"
        }
        val safeBass = if (bassStrength >= 0) Math.max(0, Math.min(1000, bassStrength)) else when (safePreset) {
            "deep" -> 600
            "podcaster" -> 350
            "studio" -> 300
            "cave" -> 450
            else -> 0
        }
        try {
            val edit = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_ENABLED, enabled)
                .putString(KEY_PRESET, safePreset)
                .putFloat(KEY_PITCH, safePitch.toFloat())
                .putInt(KEY_BASS, safeBass)
            if (bandsCsv.isNotEmpty() || safePreset != "custom") {
                edit.putString(KEY_BANDS, (bandsCsv as java.lang.String).trim())
            }
            edit.apply()
        } catch (_: Throwable) {
        }
        if (!enabled || safePreset == "off") {
            release()
        }
    }

    fun setConfigJson(context: Context, raw: String) {
        val text = (raw as java.lang.String).trim()
        if (!(text as java.lang.String).startsWith("{")) {
            setConfig(context, text != "off" && text.isNotEmpty(), text, 1.0)
            return
        }
        try {
            val obj = org.json.JSONObject(text)
            val preset = obj.optString("preset", "off")
            val pitch = obj.optDouble("pitch", 1.0)
            val bassPct = obj.optInt("bass", -1)
            val bassStr = if (bassPct >= 0) bassPct * 10 else -1
            val bands = obj.optString("bands", "")
            setConfigFull(context, preset != "off", preset, pitch, bassStr, bands)
        } catch (_: Throwable) {
            setConfig(context, false, "off", 1.0)
        }
    }

    fun getPreset(context: Context): String {
        return try {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_PRESET, "off") ?: "off"
        } catch (_: Throwable) {
            "off"
        }
    }

    fun getPitch(context: Context): Float {
        return try {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getFloat(KEY_PITCH, 1.0f)
            Math.max(0.5f, Math.min(1.8f, raw))
        } catch (_: Throwable) {
            1.0f
        }
    }

    fun getBass(context: Context): Int {
        return try {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_BASS, 0)
            Math.max(0, Math.min(1000, raw))
        } catch (_: Throwable) {
            0
        }
    }

    fun getBands(context: Context): String {
        return try {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(KEY_BANDS, "") ?: ""
        } catch (_: Throwable) {
            ""
        }
    }

    private fun parseBands(csv: String): IntArray {
        val clean = (csv as java.lang.String).trim()
        if (clean.isEmpty()) return IntArray(0)
        val parts = (clean as java.lang.String).split(",")
        val out = IntArray(parts.size)
        for (i in 0 until parts.size) {
            val p = (parts[i] as java.lang.String).trim()
            out[i] = try { Integer.parseInt(p) } catch (_: Throwable) { 0 }
        }
        return out
    }

    fun applyToSession(context: Context, sessionId: Int): Boolean {
        if (sessionId <= 0) return false
        val preset = getPreset(context)
        if (preset == "off") {
            release()
            return false
        }
        return try {
            release()
            val equalizer = Equalizer(0, sessionId)
            val bands = equalizer.numberOfBands.toInt()
            val range = equalizer.bandLevelRange
            val minDb = range[0].toInt()
            val maxDb = range[1].toInt()
            val custom = parseBands(getBands(context))
            for (i in 0 until bands) {
                val frac = if (bands > 1) i.toDouble() / (bands - 1).toDouble() else 0.5
                val target = if (preset == "custom" && custom.isNotEmpty()) {
                    val cIdx = Math.min(custom.size - 1, (frac * (custom.size - 1)).toInt())
                    custom[cIdx] * 100
                } else {
                    when (preset) {
                        "deep" -> if (frac < 0.35) maxDb / 2 else minDb / 3
                        "chipmunk" -> if (frac > 0.65) maxDb / 2 else minDb / 3
                        "radio" -> if (frac in 0.25..0.75) maxDb / 2 else minDb / 2
                        "robot" -> if (i % 2 == 0) maxDb / 2 else minDb / 2
                        "studio" -> if (frac < 0.2 || frac > 0.8) maxDb / 3 else 0
                        "podcaster" -> if (frac < 0.25) maxDb / 2 else if (frac > 0.7) maxDb / 3 else minDb / 5
                        "lofi" -> if (frac > 0.65) minDb / 2 else if (frac < 0.35) maxDb / 3 else 0
                        "megaphone" -> if (frac in 0.3..0.7) (maxDb * 3) / 4 else minDb / 2
                        "cave" -> if (frac < 0.3) maxDb / 2 else if (frac > 0.7) minDb / 4 else maxDb / 4
                        "bright" -> if (frac > 0.55) maxDb / 2 else 0
                        else -> 0
                    }
                }
                val clamped = Math.max(minDb, Math.min(maxDb, target))
                equalizer.setBandLevel(i.toShort(), clamped.toShort())
            }
            equalizer.enabled = true
            eq = equalizer

            val bassStr = getBass(context)
            if (bassStr > 0) {
                val bb = BassBoost(0, sessionId)
                if (bb.strengthSupported) {
                    bb.setStrength(bassStr.toShort())
                    bb.enabled = true
                    bass = bb
                } else {
                    bb.release()
                }
            }
            true
        } catch (_: Throwable) {
            release()
            false
        }
    }

    fun playTestTone(context: Context): Boolean {
        return try {
            val tg = android.media.ToneGenerator(android.media.AudioManager.STREAM_MUSIC, 65)
            val pitch = getPitch(context)
            val tone = when {
                pitch < 0.85f -> android.media.ToneGenerator.TONE_DTMF_0
                pitch > 1.2f -> android.media.ToneGenerator.TONE_DTMF_9
                else -> android.media.ToneGenerator.TONE_PROP_BEEP
            }
            tg.startTone(tone, 220)
            android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                try { tg.release() } catch (_: Throwable) {}
            }, 320L)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private const val KEY_CUSTOM_PRESETS = "custom_presets_json"
    @Volatile private var cachedPresetsJson: String? = null
    @Volatile private var cachedPresetsAt: Long = 0L

    fun saveCustomPreset(context: Context, name: String, bandsCsv: String, pitch: Double): Boolean {
        val cleanName = (name as java.lang.String).trim()
        if (cleanName.isEmpty() || cleanName.length > 40) return false
        return try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val root = org.json.JSONObject(prefs.getString(KEY_CUSTOM_PRESETS, "{}") ?: "{}")
            val entry = org.json.JSONObject()
            entry.put("bands", (bandsCsv as java.lang.String).trim())
            entry.put("pitch", Math.max(0.5, Math.min(1.8, pitch)))
            root.put(cleanName, entry)
            val out = root.toString()
            prefs.edit().putString(KEY_CUSTOM_PRESETS, out).apply()
            cachedPresetsJson = out
            cachedPresetsAt = System.currentTimeMillis()
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun deleteCustomPreset(context: Context, name: String): Boolean {
        return try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val root = org.json.JSONObject(prefs.getString(KEY_CUSTOM_PRESETS, "{}") ?: "{}")
            root.remove((name as java.lang.String).trim())
            val out = root.toString()
            prefs.edit().putString(KEY_CUSTOM_PRESETS, out).apply()
            cachedPresetsJson = out
            cachedPresetsAt = System.currentTimeMillis()
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun listCustomPresetsJson(context: Context): String {
        val now = System.currentTimeMillis()
        val hit = cachedPresetsJson
        if (hit != null && now - cachedPresetsAt < 5000L) return hit
        return try {
            val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_CUSTOM_PRESETS, "{}") ?: "{}"
            cachedPresetsJson = raw
            cachedPresetsAt = now
            raw
        } catch (_: Throwable) {
            "{}"
        }
    }

    fun importCustomPresetsJson(context: Context, rawJson: String): Boolean {
        return try {
            val parsed = org.json.JSONObject((rawJson as java.lang.String).trim())
            val out = parsed.toString()
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_CUSTOM_PRESETS, out)
                .apply()
            cachedPresetsJson = out
            cachedPresetsAt = System.currentTimeMillis()
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun release() {
        try {
            eq?.release()
        } catch (_: Throwable) {
        }
        eq = null
        try {
            bass?.release()
        } catch (_: Throwable) {
        }
        bass = null
    }
}
