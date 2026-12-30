package app.bettercord.diag

import android.content.Context
import android.media.MediaPlayer
import android.os.Build
import android.os.PowerManager
import org.json.JSONArray
import java.io.File

/**
 * DiagVoiceSfx: native helper for custom voice SFX packs (files/sfx/) and
 * battery-saver detection (oledAutoBatterySaver). Strictly compat_relocate safe.
 */
object DiagVoiceSfx {
    private const val SFX_DIR = "sfx"
    private var activePlayer: MediaPlayer? = null

    private fun sfxFolder(context: Context): File {
        val dir = File(context.filesDir, SFX_DIR)
        if (!dir.exists()) {
            try {
                dir.mkdirs()
            } catch (_: Throwable) {
            }
        }
        return dir
    }

    private fun isAudioFile(name: String): Boolean {
        val lower = (name as java.lang.String).toLowerCase(java.util.Locale.US) as java.lang.String
        return lower.endsWith(".ogg") || lower.endsWith(".mp3") || lower.endsWith(".wav")
    }

    fun listPacksJson(context: Context): String {
        val arr = JSONArray()
        try {
            val files = sfxFolder(context).listFiles()
            if (files != null) {
                for (i in 0 until files.size) {
                    val f = files[i]
                    if (f != null && f.isFile && isAudioFile(f.name)) {
                        arr.put(f.name)
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return arr.toString()
    }

    fun stop() {
        val p = activePlayer
        activePlayer = null
        if (p != null) {
            try {
                if (p.isPlaying) p.stop()
            } catch (_: Throwable) {
            }
            try {
                p.release()
            } catch (_: Throwable) {
            }
        }
    }

    private fun resolveAudioFile(context: Context, name: String): File? {
        val dir = sfxFolder(context)
        if (isAudioFile(name)) {
            val exact = File(dir, name)
            return if (exact.isFile && exact.length() > 0L && exact.length() <= 12L * 1024L * 1024L) exact else null
        }
        val exts = arrayOf(".ogg", ".mp3", ".wav")
        for (i in 0 until exts.size) {
            val candidate = File(dir, name + exts[i])
            if (candidate.isFile && candidate.length() > 0L && candidate.length() <= 12L * 1024L * 1024L) {
                return candidate
            }
        }
        return null
    }

    fun play(context: Context, fileName: String): Boolean {
        val clean = (fileName as java.lang.String).trim()
        if (clean.isEmpty()) return false
        if ((clean as java.lang.String).indexOf("/") >= 0 || (clean as java.lang.String).indexOf("..") >= 0 || (clean as java.lang.String).indexOf("\\") >= 0) return false
        val target = resolveAudioFile(context, clean) ?: return false
        stop()
        return try {
            val mp = MediaPlayer()
            mp.setDataSource(target.absolutePath)
            mp.setOnCompletionListener(object : MediaPlayer.OnCompletionListener {
                override fun onCompletion(player: MediaPlayer?) {
                    stop()
                }
            })
            mp.setOnErrorListener(object : MediaPlayer.OnErrorListener {
                override fun onError(player: MediaPlayer?, what: Int, extra: Int): Boolean {
                    stop()
                    return true
                }
            })
            mp.prepare()
            mp.start()
            activePlayer = mp
            true
        } catch (_: Throwable) {
            stop()
            false
        }
    }

    fun isPowerSaveMode(context: Context): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= 21) {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                pm != null && pm.isPowerSaveMode
            } else {
                false
            }
        } catch (_: Throwable) {
            false
        }
    }
}
