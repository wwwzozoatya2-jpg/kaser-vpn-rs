package rs.clash.android.panel

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.withContext
import rs.clash.android.model.Profile
import rs.clash.android.model.ProfileListJson
import uniffi.clash_android_ffi.EyreException
import uniffi.clash_android_ffi.formatEyreError
import uniffi.clash_android_ffi.verifyConfig
import java.io.File
import java.io.IOException

/**
 * The one place that pulls the panel's subscription and writes it to the profile on disk.
 * The Proxy tab's refresh and the Profile tab's sync both go through here, so a refresh always
 * means a real fetch and never a re-read of the copy already on the phone.
 */
object PanelProfile {
	private const val PREFS = "file_prefs"
	const val FILE_NAME = "kaser-panel.yaml"

	data class Written(
		val count: Int,
		val changed: Boolean,
		val active: Boolean,
		val file: File,
	)

	fun file(context: Context): File = File(context.filesDir, FILE_NAME)

	fun exists(context: Context): Boolean = file(context).isFile

	/** Fetches now and rewrites the profile. The failure carries a message fit for the user. */
	suspend fun refreshNow(context: Context): Result<Written> =
		withContext(Dispatchers.IO) {
			val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
			val level = KaserPanel.level(prefs)
			when (val result = KaserPanel.sync(KaserPanel.credentials(prefs))) {
				is KaserPanel.Result.Failure -> Result.failure(IOException(result.message))
				is KaserPanel.Result.Pending -> Result.failure(IOException("Waiting for approval in the panel"))
				is KaserPanel.Result.Links -> {
					val dir = context.filesDir
					val (ads, adult) = KaserPanel.blocklists(level, dir)
					val (yaml, count) = KaserPanel.toClashYaml(result.lines, ads, adult)
					if (count == 0) {
						return@withContext Result.failure(IOException("The panel answered, but with no usable configs"))
					}
					val target = file(context)
					val old = if (target.exists()) target.readText() else null
					val tmp = File(dir, "$FILE_NAME.tmp")
					tmp.writeText(yaml)
					try {
						verifyConfig(tmp.absolutePath)
					} catch (e: Exception) {
						tmp.delete()
						val detail = (e as? EyreException)?.let { formatEyreError(it) } ?: e.message.orEmpty()
						return@withContext Result.failure(IOException("Converted config was rejected: " + detail.take(200)))
					}
					if (!tmp.renameTo(target)) {
						tmp.copyTo(target, overwrite = true)
						tmp.delete()
					}
					val active = ensureEntry(context, target)
					Result.success(Written(count, old != yaml, active, target))
				}
			}
		}

	/**
	 * Keeps the saved profile list pointing at the file just written: the entry is refreshed, and
	 * added when the list does not have it yet. An active profile the user chose is never replaced.
	 */
	private fun ensureEntry(
		context: Context,
		target: File,
	): Boolean {
		val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
		val stored = prefs.getString("profiles_list", null)
		val list =
			try {
				stored?.let(ProfileListJson::decode)?.toMutableList() ?: mutableListOf()
			} catch (_: Exception) {
				mutableListOf()
			}
		val now = System.currentTimeMillis()
		val index = list.indexOfFirst { it.filePath == target.absolutePath }
		if (index >= 0) {
			list[index] = list[index].copy(fileSize = target.length(), lastUpdated = now)
		} else {
			val activeElsewhere = list.any { it.isActive }
			list +=
				Profile(
					name = KaserPanel.PROFILE_NAME,
					filePath = target.absolutePath,
					fileSize = target.length(),
					lastUpdated = now,
					isActive = !activeElsewhere,
				)
		}
		val activePath = list.firstOrNull { it.isActive }?.filePath
		prefs.edit {
			putString("profiles_list", ProfileListJson.encode(list))
			if (activePath != null) putString("profile_path", activePath)
		}
		return activePath == target.absolutePath
	}

	/** True once the panel profile is the active one, so a refresh knows it is worth fetching. */
	fun isActive(context: Context): Boolean {
		val active =
			context
				.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
				.getString("profile_path", null)
		return active != null && active == file(context).absolutePath
	}
}

/** Tells the Proxy tab that the profile on disk changed, so it reloads instead of showing the old list. */
object PanelSyncBus {
	val changes = MutableSharedFlow<Unit>(extraBufferCapacity = 4)

	fun notifyChanged() {
		changes.tryEmit(Unit)
	}
}
