package app.bettercord.patches

import app.morphe.patcher.patch.PatchException
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Exact, inspected HBC98 functions. No eval, runtime hook, remote loader or settings dependency. */
internal object HbcPrivacy {
    const val ORIGINAL_SHA256 = "2697407439e5780177e4afd77585edd34943f6935c172049d35955d4d6381a6a"
    data class Target(val id: Int, val name: String, val offset: Int, val size: Int,
                      val header: String, val sha256: String, val promise: Boolean, val expandedHeaderHash: String)
    private fun toHex(bytes: ByteArray): String {
        val hex = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in 0 until bytes.size) {
            val v = bytes[i].toInt() and 255
            out[i * 2] = hex[v ushr 4]
            out[i * 2 + 1] = hex[v and 15]
        }
        return String(out)
    }
    fun digest(bytes: ByteArray, algorithm: String = "SHA-256") =
        toHex(MessageDigest.getInstance(algorithm).digest(bytes))
    fun hex(value: String): ByteArray {
        val len = value.length / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            val hi = Character.digit(value[i * 2], 16)
            val lo = Character.digit(value[i * 2 + 1], 16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
    private inline fun checkSpec(condition: Boolean, message: () -> String) {
        if (!condition) throw PatchException(message())
    }

    fun verifyOriginal(bytes: ByteArray) {
        checkSpec(digest(bytes) == ORIGINAL_SHA256) {
            "Unsupported Discord JavaScript bundle; use the original 359.20 - Stable APKM"
        }
    }
    /** Same check, streamed: never holds the 55 MB bundle in memory on the patching device. */
    fun verifyOriginal(file: File) {
        checkSpec(streamDigest(file, "SHA-256", file.length()) == ORIGINAL_SHA256) {
            "Unsupported Discord JavaScript bundle; use the original 359.20 - Stable APKM"
        }
    }
    private fun streamDigest(file: File, algorithm: String, length: Long): String =
        toHex(streamDigestBytes(file, algorithm, length))
    private fun streamDigestBytes(file: File, algorithm: String, length: Long): ByteArray {
        val digest = MessageDigest.getInstance(algorithm)
        file.inputStream().use { input ->
            val buffer = ByteArray(1 shl 20)
            var left = length
            while (left > 0) {
                val read = input.read(buffer, 0, minOf(buffer.size.toLong(), left).toInt())
                if (read < 0) break
                digest.update(buffer, 0, read)
                left -= read
            }
        }
        return digest.digest()
    }

    // HBC98 opcodes (Hermes 250829098 BytecodeList.def) and the pinned bundle's string IDs.
    const val OP_NEW_OBJECT = 4; const val OP_GET_GLOBAL = 61; const val OP_GET_BY_ID = 69; const val OP_TRY_GET_BY_ID = 72
    const val OP_CALL1 = 108; const val OP_CALL2 = 110; const val OP_RET = 118
    const val OP_LOAD_PARAM = 137; const val OP_LOAD_CONST_STRING = 144; const val OP_LOAD_UNDEFINED = 147; const val OP_LOAD_FALSE = 150
    /** String table IDs of "Promise", "resolve" and "" in the pinned 359.20 bundle. */
    const val PROMISE_ID = 29; const val RESOLVE_ID = 201; const val EMPTY_STRING_ID = 255
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    // GetGlobalObject r6; TryGetById r7,r6,cache0,Promise; GetById r8,r7,cache1,resolve; Call1 r6,r8,r7; Ret r6.
    // r6+ are GC-visible pointer-capable registers in all inspected Promise targets;
    // r0..r5 can be reserved number/non-pointer registers in Hermes V1.
    // Keep the Promise contract of track()/drain()/send(); do not return undefined to .then() callers.
    val resolvedPromise = bytes(OP_GET_GLOBAL, 6, OP_TRY_GET_BY_ID, 7, 6, 0, PROMISE_ID and 255, PROMISE_ID ushr 8,
        OP_GET_BY_ID, 8, 7, 1, RESOLVE_ID and 255, RESOLVE_ID ushr 8, OP_CALL1, 6, 8, 7, OP_RET, 6)
    // Match Sentry's own empty-envelope branch: Promise.resolve({}), not an undefined response.
    // NewObject is opcode 4. 1.3.6 and earlier wrote 9 (NewFastArray), which made the rest of the stub misdecode.
    val resolvedEmptyObject = bytes(OP_GET_GLOBAL, 6, OP_TRY_GET_BY_ID, 7, 6, 0, PROMISE_ID and 255, PROMISE_ID ushr 8,
        OP_GET_BY_ID, 8, 7, 1, RESOLVE_ID and 255, RESOLVE_ID ushr 8, OP_NEW_OBJECT, 9, OP_CALL2, 6, 8, 7, 9, OP_RET, 6)
    val returnFalse = bytes(OP_LOAD_FALSE, 6, OP_RET, 6)
    val returnEmptyObject = bytes(OP_NEW_OBJECT, 6, OP_RET, 6)
    val returnEmptyString = bytes(OP_LOAD_CONST_STRING, 6, EMPTY_STRING_ID and 255, EMPTY_STRING_ID ushr 8, OP_RET, 6)
    // LoadConstUndefined r6; LoadParam r7, 2; Call1 r6, r7, r6; Ret r6 (invokes callback parameter directly).
    val callParam2 = bytes(OP_LOAD_UNDEFINED, 6, OP_LOAD_PARAM, 7, 2, OP_CALL1, 6, 7, 6, OP_RET, 6)
    val returnUndefined = bytes(OP_LOAD_UNDEFINED, 6, OP_RET, 6) // LoadConstUndefined r6; Ret r6.
    private val falseTargets = setOf("shouldCollectMetrics", "isTracing", "shouldRun", "isZoomedExperimentEnabled",
        "isJankScreenReportingEnabled", "isNavigationTTIEnabled", "recordComponentSpan",
        "isClickstreamEnabled", "clickstreamExperimentEnabled")
    private val emptyObjectTargets = setOf("expandEventProperties", "getLocation", "getReadyPayloadByteSizeAnalytics")
    private val emptyStringTargets = setOf("captureException", "captureCrash")
    fun stub(target: Target) = when {
        target.name in falseTargets -> returnFalse
        target.name in emptyObjectTargets -> returnEmptyObject
        target.name in emptyStringTargets -> returnEmptyString
        target.name == "timeRequire" -> callParam2
        !target.promise -> when (target.name) {
            "startRecordingAnalyticsEvents" -> bytes(OP_LOAD_UNDEFINED, 1, OP_RET, 1)
            "trackCrash" -> bytes(OP_LOAD_UNDEFINED, 8, OP_RET, 8)
            "recordLateComponentLayout" -> bytes(OP_LOAD_FALSE, 7, OP_RET, 7)
            else -> returnUndefined
        }
        target.name == "send" -> resolvedEmptyObject
        else -> resolvedPromise
    }
    // Hermes shares one body between functions with identical bytecode. Every target here owns its body:
    // trackAppUIViewed2 shared createThread_'s (forum posts, #93), trackHeartbeat shared poll-vote and
    // stage-join code, and the module-2 Set.add and Date.now() closures shared other modules' helpers.
    val analytics = listOf(
        Target(39182, "increment", 18976854, 96, "b4431d000080000000000020", "d3012f8387bee6e9cd42408282408a5ab1c4c8636fc87cf60fcbd1ea8b0eda69", false, "07abc5027fd07cc50593d6aba99e5bd1c7e2139ae10a5da1919d270fb17e9529"),
        Target(39183, "distribution", 18976950, 114, "dc431d000080000000000020", "9b43e2abd0bce523f807e879f65d481897ff49b6c09155c599ce6fa05ab72235", false, "5bfbc46ded72dcde4755bf7455eaa609558615f2a7439b1a1d1f544e7979ccb7"),
        Target(39184, "_flush", 18977064, 181, "04441d000080000000000020", "5939181becc3b39cf59189b172c40a073c919e949dd08922b1e2d2b8fb9c2eb0", false, "a554e511bcd897196f333c09622f1989defb52a3b9e18667618b5f8ec7a0a55e"),
        Target(26413, "track", 17535686, 286, "c6920b071e813910170e0006", "d26e1bf84733c0b3420d057adffb1a922fa14caad3dfc5081d7e79760575506f", true, ""),
        Target(83666, "track", 27735616, 539, "4036a7071b8279201d0e0006", "5ea54aeca1fee355f5055936368d5cae894b17b90f14da81011d553797d3401b", true, ""),
        Target(83670, "drainEventsQueue", 27736307, 248, "2cb935000080000000000020", "c8d88e40a17d4f073c5ac9562a1eb0f9d7c8d6aa9f4110069f5044320c4d8983", true, "0c9fde528d63838e09864c867536f8f777b53087b393213242c127a9bf75462a"),
        Target(83671, "submitEventsImmediately", 27736555, 250, "54b935000080000000000020", "5cec2a6c02e6cf31d8f599d1f50a89939e39db19bd5e47a2e7e405a7b1c104f8", true, "4456807fedfb6bbfd94230ff0267a98f213a03b70107de16264fb696d5ca6351"),
        Target(83672, "flushQueuedEvents", 27736805, 266, "7cb935000080000000000020", "17528f28065021bdee49b080689635b14e1c15afcc9d23de68aea64abaa1b773", true, "66510f6eba424f50b02749ca5bae9c0020fd062b338186963f0f5b16306730bc"),
        Target(83673, "sendTelemetryEvent", 27737071, 346, "a4b935000080000000000020", "c4d5b0a4fc4124612a61b9f170b1f140288bdef7d1a3de7e15eb69b3c9b3b929", true, "1cad9b22ec3fad30166f89db26e033cdfbf924ecb726196adb483d42a1540313"),
        Target(83669, "scheduleDrain", 27736155, 152, "04b935000080000000000020", "9aa2538353c9af8f156240b4dcc035c3ce5a696ba26382d87f7f153dc14bd054", false, "a018979602ef84ca62fef008ef56c1b766f9862c09904124aad73272737a90ce"),
        Target(26416, "startRecordingAnalyticsEvents", 17536008, 13, "e80f16000080000000000020", "645fedb3791434b0327d0906ba36e9092b6011627c08db439b28a0b7415f2037", false, "0e58c28f421bbd422b88cea332519607e8a6626aab688f98c51312f9cf7923d9"),
        Target(26348, "addBreadcrumb", 17533925, 84, "c00516000080000000000020", "1cd1b011c6086048d6aa8f9431e130441d9e5c3c8ff62280db01696950e26544", false, "80f80eb23aed40575ba6638ce5c2589e888a31104cc2f75c0cbf5c67614ece41"),
        Target(26349, "expandEventProperties", 17534009, 710, "e80516000080000000000020", "9956e13a29d05f65973e5beacb5e6a1fe218a1173f5c65c87677c0c5772870b5", false, "51400c281f6bdd83ebf6f4687d20392df0aa94725e6df4f796ef9c1abddead6e"),
        Target(26350, "debugLogEvent", 17534719, 79, "100616000080000000000020", "3aa617ddea4952c1b793b525bd0f8ddc0d9190cd2cec17c7ed7330d21960ed23", false, "0051ecfc80aa9da33cd7e7253021ff48fd8ad5d0bb8a74bd940ae27f5af4e493"),
        Target(26421, "trackNetworkAction", 17536124, 135, "b01016000080000000000020", "3f594727da48519a6895666202feae4b3a8f6baaf70554f40bdba1d86ff45abe", false, "7417cdf776ee5d8f2b256b7324f6794f637de5cce59b3ad8eabc5e3977f19e6e"),
        Target(26424, "setCurrentImpression", 17536293, 52, "001116000080000000000020", "3e2e2ba0278bb605feac00b5ee5d49224585bdb1092940eba752afa3c9d414e9", false, "151bc998a30b3264701f56bd651de4fc09e19e4ab31e225353b30a942a0b35bf"),
        Target(26425, "cleanupImpression", 17536345, 52, "281116000080000000000020", "f3b1b34eb9589ee2669581d0268bce8e3cd84916d1e5473a58f960dd675cda95", false, "e7e668cfdf0902ccfa1e8047208d39a6d9f01e5d475d9ca378cc1a226aa150c7"),
        Target(26426, "setDebugTrackedData", 17536397, 59, "501116000080000000000020", "c973b0cac2ed0c7a3bb6615d2b2a6e3f162dfa216a769c42d91ea7630c4b41a4", false, "44f100ed5837f560e8a7acef68f58d8d7440364bc21342844a0c8fb5cd81d3a1"),
        Target(26427, "getLocation", 17536456, 51, "781116000080000000000020", "11cc3d45a200be740bba8bae28fa20ddeae82523f0ce51fd31dce99e68b0318e", false, "c9a7587a62fd3877f89f219a6bd348bb4b77125fab59641b2807751015d05a30"),
        Target(39722, "_trackHeartbeat", 19040248, 61, "a8931d000080000000000020", "7287d86aedca78d354cb56bccd1a774ea65aa0196361d20b72ac8cb9f44791ef", false, "ac0041831cf90b9d53735a67dd6689c0c222d23dc072a6622ac55745f19189c3"),
        Target(45980, "isClickstreamEnabled", 19941852, 114, "142321000080000000000020", "01303de67f8d96849a34b0e91627793375d1e988630b111019cb6168fd7eba18", false, "149568c8fa846bd1bb2740087c5e143993c58d452967fb1fd13c7f9a4ad12f05"),
        Target(45983, "clickstreamExperimentEnabled", 19942359, 35, "9c2321000080000000000020", "b8d417e865ed3b6c06d1bcba525268b0ac69a28ef4b9f6862d994ec1cf8d3d34", false, "123dd9024a84cd87725475d09db0ebe3abc00896ef9c425f5cff3db086a02b42"),
        Target(37574, "trackImpression", 18744599, 397, "50571c000080000000000020", "9ed5f3708ca42aec9602f5e276cd513e047d595ea16f91807811f839e9a685ec", false, "48799add73a2c30ed7242663bd485f63f18e8f13fdc6ab1ba0044aa9b6488b50"),
        Target(37575, "useTrackImpression", 18744996, 193, "78571c000080000000000020", "54c7ecd59e9d6be0e4a2cb27f3c0d887286e1588383e49d20f60295294125238", false, "2eba9eaf8516aa13c6cc1a4414cdb06bb183ccf135b25209d085370972b10c63"),
        Target(60225, "trackSearchOpened", 22590825, 206, "8c6829000080000000000020", "9864703d185532d736e0f2cec11caea2ad28d76c3e015e3002677f4119890d36", false, "fc0bd61e902277cd050df33a3f32ecba25a8b33e4677ac723e7a7d5a61b71a75"),
        Target(60226, "trackSearchStarted", 22591031, 442, "b46829000080000000000020", "44f3a44b7ab805352b3c2320a2457ac897d98d3e086d63ee05f67ae55b8b339c", false, "12509f218327c31e7d6e20594fb6442e0593f14ed2001b635dce9ad0b224ed6b"),
        Target(60227, "trackSearchResultClicked", 22591473, 429, "dc6829000080000000000020", "c9256dce328154f80f57dc5276882a2b5c097c04375dd02acc5e24b03db26ba4", false, "0a80cb68251a9bd3da960e4adabbc8bcd28551474b611ca7ae574839100134d8"),
        Target(60228, "trackSearchResultReturned", 22591902, 429, "046929000080000000000020", "23e98e0d38e19ccfd81e9ad018a6c487a8b45b50b5bd20b9ea2ac136767b314a", false, "64d893e379fb723e8e843a59f8260fcefd19831ead9c13ad4ea981a77eed581d"),
        Target(60229, "trackSearchEmptyResult", 22592331, 300, "2c6929000080000000000020", "5a68c8c458dca77b9afd604c4e3c56f05cceaefdab27f7c58b1e21332e07e509", false, "7c8f03eb7b1ae2aca9047feff6a3d1fb28f9cc3300830d1230fd1618e929120a"),
        Target(60230, "trackSearchEmptyMessageResult", 22592631, 300, "546929000080000000000020", "6f3ede493ffa0dcd8dc306655966119b6ccc4f0d49f32b44451421b0a18d2b24", false, "f3b434ee3974b3efd58b1bc4a313da72e21ae3c94088ab2b34be70e5f87d8285"),
        Target(60231, "trackSearchClosed", 22592931, 73, "7c6929000080000000000020", "74417d09ae65c11535de229d9a2e048aa812dfa4c426b013aab795862bc15d7c", false, "5a51a9bfca6b00b14ff517745f7ac95963b3cf9b8b345c888c658025e4d82106"),
        Target(60232, "trackSearchIndexing", 22593004, 181, "a46929000080000000000020", "d38000282d032559b62d91889dc0e7ea14abc85520e7b4efb2184bc04990f652", false, "c538c0d07d23dffee8a91baa7fc72fe73e6fcd5a4b0362967876cecde1f3681f"),
        Target(60233, "trackSearchHistoryClicked", 22593185, 194, "cc6929000080000000000020", "beaac28525219c4675c04fc3fde8326f5148ce2b8e0e157de9161fb3b427e079", false, "92a7ac6f1ea616bfcac97b0dc87314188df7cb4d351c77cb30f9a6b82c4d471e"),
        Target(60234, "trackSuggestedSearchClicked", 22593379, 176, "f46929000080000000000020", "1cdbe0bb502f785a81936d64a92b85e4dec34897ce135c02aef3c715e9611280", false, "eb90f8b02506b3ee9379fecd6737ce0b926a4578414584ed6fa8c6494f49adc0"),
        Target(60235, "trackSearchFilterAdd", 22593555, 298, "1c6a29000080000000000020", "237d5efafdd34e1ae1fc3b33354ad466e93b890cca89c504a3f763eaa5260101", false, "a2135178c92050b522ea647da0147f61272fd7bc6b54c34915023ab774644620"),
        Target(60236, "trackSearchFilterRemove", 22593853, 299, "446a29000080000000000020", "f22662ca693bfad51e93a1fd96832606a2770673e01796ae8eb7702205e3779b", false, "012e6132e2ce58ab363ccf2bb4021ab0d2bc8d3568be4505f2949a19d5143135"),
        Target(60237, "trackSearchTabSelected", 22594152, 161, "6c6a29000080000000000020", "aa6e5efe8ccf056fb1d25d3dfd04f7172ff28358093c04e60af7d94579cae553", false, "bde8e9f6e3a022dbf1a59652db54ec04895e3dff41b4d1ef09d4e0a880d823e6"),
        Target(65817, "logReadyPayloadReceived", 23901998, 509, "24752c000080000000000020", "7aa7981d71621bdb91111f8a98c5338f0eaa1c0b4fd2bc2a6e42bc791319b30a", false, "4eb18fbd095ee32b22171945fa3a32c574ea7cef266142771e0ebaf9f96ce057"),
        Target(65819, "getReadyPayloadByteSizeAnalytics", 23902608, 872, "84752c000080000000000020", "6d36b19be23254e7829c298ba78c46bcf29955361dfcfb3b2ffdb8b5bbadc6d9", false, "53f4dd14896b8888a8e2c22cd246bf729715d329e1d0ef8d56e6599f8f60a11b"),
        Target(65820, "logGatewayConnected", 23903480, 150, "ac752c000080000000000020", "9f546eb914ea25115f58062ab1c0d4ca246097fee89a6e80493924581081fdf3", false, "1ac7b50e8f7d5cb62ee130d3d13f3ad224a6ae16df420c6c6a5cfdd897a92d47"),
        Target(65822, "logResumeAnalytics", 23903697, 318, "fc752c000080000000000020", "aa86d9f4d3d29f32c079dadbc5e4b394d6356e54b882aa0e2098b29d27155533", false, "7828b379fbd4f0ed06a83e53204028b76b1382b2defd4262a7a734e9dad4759c"),
        Target(76533, "componentDidMount", 26385170, 405, "ac7432000080000000000020", "a48b62359d58c9c212bd5c2bbc2474a3795486d1b8c01174af5a168a89bc0232", false, "d8fc6dc93256e9e19f6050869f997353ffd2671569e0ffee3792469355c8c3f7"),
        Target(76534, "componentDidUpdate", 26385575, 1499, "d47432000080000000000020", "eb5ee2042a43840e077ece9ae03bac1f864d13ee3252e456aaf9bdb2445d97fb", false, "f8aadb5c88c10de1d41c5fd001bbb52bafcbe2a159883ed83be288413f3c7385"),
        Target(76536, "_trackWithMetadata", 26387126, 163, "247532000080000000000020", "78459daeecd3f9e89e4cfd9b3819e0864a71ccd7312a41102382c59f68686736", false, "97dcd5e15942a217350d38a3d434da3091e5ceccff4cab17b55b0abed65ac3db"),
        Target(77866, "_initialize", 26839489, 103, "7c4133000080000000000020", "3e5a093de0dd58743d5d92aaa23ef127be64d310548e08344abdaaa40f24ee2e", false, "c588faa422eea3b5981c1bda0dbfbbf7c547abc9d9d62e0a7aaf03411a9edb33"),
        Target(77868, "_trackStartSpeaking", 26839647, 238, "cc4133000080000000000020", "e76e3deb7ffcc9b21a525cd6ce1011f19798d6b2e1f8b88678c1f5d5c943293f", false, "083f4c8da76231df2f7509547f37d734afeb44f4187fb67189d4ada1b0916474"),
        Target(77869, "_trackStartListening", 26839885, 237, "f44133000080000000000020", "4a2e175349552fb28cd7105619fa67c4d44871cefc2d7369541138d8b90f43b8", false, "0ccef8bf6ee21de94fa840ede023b9d3605e81bb13cec163784bdd1ea0005189"),
        Target(70759, "trackPlayableEvent", 24850150, 143, "34262f000080000000000020", "94f187d367c770314e188531ce47d21ad011c4c69f59bee497566cb0ab9df75b", false, "974d7c9d722a73e6020194d817fa9969842a27f9d8636fb79921bfb288a812d1"),
        Target(59109, "useCheckpointStartedAnalytics", 22287676, 46, "3cc228000080000000000020", "f565c5f59ddbe202ef6935101851aa7fc2beec8847e0d71ae1d4a507e1058e29", false, "45c9ae8b6d06aca45ae9809e99cec3f7013a6d00e2d45ba2906dbee70b1f52c8"),
        Target(59115, "useCheckpointScreenshotAnalytics", 22288027, 33, "2cc328000080000000000020", "e29f54355ab78a7e5d2b6c22d55b11b5a74a6166b1377d91450af4282df517c2", false, "dfeeea9fb6a309eafcb5f55a16a39eda9dbe2425397d8e0233d184fd5874697a"),
    )
    val telemetry = listOf(
        Target(33637, "shouldCollectMetrics", 18314181, 86, "ec0a1a000080000000000020", "5e0eade3ae13bed12e13a6b6b8a4a52eb97fe47adc8397a04419f80647c9c1c8", false, "494dc2fa60a9e1b326ac9824cfaff2d1c4aded41f08e55cc5d1c7b1e79e4fe36"),
        Target(79904, "installWebsocketTelemetryHook", 27286550, 181, "307b34000080000000000020", "c8aa90e83569af1d1b36c969e3030f9fc2bc366a47e70988d0de34972aedd7d5", false, "8f899ddaa53888121e1c904b24090dcc4dcb32384c0713ddaec6a31b6b2c5d1e"),
        Target(28516, "append", 17887558, 88, "882617000080000000000020", "918cf56ef2b7563b36d93de61bb09d33098ce06a2edf8696981038e8a9804526", false, "99266dfc68ad863a4a2655db7aff7cd0046e71d0cebe9f84970ea92b103cdc2e"),
        Target(28519, "append", 17887707, 52, "002717000080000000000020", "b561c3c6e9f58d24ce627ff9ea2f2a3bcb56268e6e8cfffd462bdb2965b7147f", false, "69eed60dff107094aae562324acd98cef147d0627871b02221880d1f68ad64e6"),
        Target(21290, "isTracing", 16826867, 79, "503513000080000000000020", "fc38b37e8dd6c3cca0eaa3ce6ec34d18d174df87cf1a4aaa04e839f7b6b05183", false, "b8cf21cb81c522bce461891605cf2f51d3b2891b4e631cb9bf38a4a2228d3adb"),
        Target(26265, "_initialize", 17525846, 183, "20f815000080000000000020", "3ca6cb835c9107ed0b1eed61949f0ee5681faeeb50d9bdf065225457a2050d82", false, "3155e8ffbdb0c282de2a7323c57c09223bda4319bf938dd91ce1f6e16bf8f9cf"),
        Target(28494, "shouldRun", 17886481, 34, "402317000080000000000020", "4ca8cc1ade4d56e11e526215046a8a17fff78d78e7dc34f9b03598afba1eee42", false, "f99aeb7bee181b64b8f274184198d67c422c52cbe14443a6ee90b25c82764780"),
        Target(28499, "isZoomedExperimentEnabled", 17886598, 35, "082417000080000000000020", "3e4041913d0baa2193552bf6135f3758f3eabbdfab4f3409c4f97b10ad33d49f", false, "57bcdf5ad23f04ccfe7a54b777a5734751c1b1ba985cf960236f0c64278e73c0"),
        Target(28505, "start", 17886859, 102, "8bee1003668035080f050105", "77cd1db81b7dc5771c16516a4d2a87ad05049fa76b898c38d0702976f75311dc", false, ""),
        Target(28511, "_kick", 17887256, 117, "c02517000080000000000020", "f0d1c6c4df8d4597b69c0281cd39b1d11977fddd4a1037a025ecc6f09cde18f6", true, "c6fea5a27bff41f7cea51f293ce66d44b87d3e2db5bfb1a700dc67d9003333a6"),
        Target(51595, "_trackAppUIViewed", 20912571, 61, "086b24000080000000000020", "6723f39b32c1e7402ae48a94d9483ddc5249d9e019e19a7e440fcdc7ea97483a", false, "c3a0f2734a0f25c81bf493d5a933af5111aa402756857a2842646df71014501d"),
        Target(51599, "trackAppOpened", 20912815, 184, "b86b24000080000000000020", "f77d0b8c07fa0d8f63cb8faac8ad323a72b9fefbe30ac3cf229e476f127bb33b", false, "e28eea50d8ebee11721f2fff3008e83318d8533862625c40b32bc2c136afc3e3"),
        Target(51600, "trackAppUIViewed", 20912999, 106, "e06b24000080000000000020", "7c1eff3b3fe8b2c5bbb36d7fff3b11261341af0410335a1d066cd9c367ed7059", false, "a4bea1bd000286b0710744e1c7b7ceb7815c0e928086861f28454eb9b9dd2481"),
        Target(51602, "trackAppLaunchCompleted", 20913105, 120, "306c24000080000000000020", "ff721c79f9a74e7edeb4c0ed65ac2b8da7178a56da4dd40c70d67565a04a1139", false, "7f5634c69bba68a4082cee1a2c194ecd62b32d30f73453283b65dcb9efb224b0"),
        Target(51744, "timeRequire", 20924824, 274, "f08024000080000000000020", "5f74c15ddcbbbb135eec2af28cc4d9380692f7a2fdd05bd3307150a4847a2601", false, "fc33362ae07a87d614e9399806e847fc5323ff23b4ade4c672b43350532372e1"),
        Target(52331, "ttiRecorded", 20984098, 51, "e4dd24000080000000000020", "2e345bdc97e1004a95fb2072b6f3023890f234e1c47638c86fe042e2527e76a5", false, "ca05b4fc1507c7176811900debe6d6fe47cb775c700b0cb4a4dec9b03154daf2"),
        Target(52335, "trackAndroidArtProfileSnapshot", 20984353, 43, "84de24000080000000000020", "2f243ec97512075c0001cb20761a7450c10f486045349d67e20e9e6ab82584b0", false, "7b1a0e21cee56b69e8e0e80d30461810b816cf9026d1442ef31914f4631a9f60"),
        Target(69276, "_initialize", 24469146, 30, "cc492e000080000000000020", "79be6447e13919286d4b2b9ee453ba2c38998275b68ba3ed4d7f3a2833d4b7a9", false, "9d8967b00d94a39d518713766f185cad55ae02214e4a0289dc1a8c329e7535c0"),
        Target(73353, "isJankScreenReportingEnabled", 25378486, 140, "0cab30000080000000000020", "6f8f1d5d9ac02eca2b74a496dc24f21c265521a1f63449337be9d6beeaba5912", false, "bf57a68068c6afa2713bb5e80f1475f1fb8d3863fcbc4314063eb9c238aa3521"),
        Target(74901, "isNavigationTTIEnabled", 25874628, 76, "947831000080000000000020", "35370fdc22003fe4cb701db8da733f2c6e93283585531562b12116537ce90ea7", false, "fe121fa1b7f9c67f7b8e7e46d3afb11cc9272e9b35d16e2797a9ca08e0ea7b2c"),
        Target(58094, "beginNavigation", 22079773, 352, "f42628000080000000000020", "da50434274ef3b24063d4210db76ee25e67e8a1a8c17250526cf0143d546a86c", false, "8857d0d4d59e0444cdc2eff8f23d678d67b55fbdeedf8c4ce7c07d0fe93700b1"),
        Target(58095, "recordComponentSpan", 22080125, 486, "1c2728000080000000000020", "87376503a7c013ad9519df2b45cdced66ccd4f678a33c9b3fe6688f5917bdc10", false, "775f5963e74741d9c2a2882df18d811f912a5c486d1a2787efdc05f43b69e3e3"),
        Target(58103, "recordLateComponentLayout", 22081369, 246, "5c2828000080000000000020", "6fbf0175c6e8a2980c1d2014791d3f0b68502f8ff58c1f25f312bbc5cf4dbf0b", false, "5a48a33a558d2d484aa335b1994dc04f8b7c48af2023f149dff4f76af9481b63"),
        Target(58107, "flush", 22081980, 236, "fc2828000080000000000020", "a87639ae09b8f53127c5030fab0e792d4e6001d92b7ed1af8edffe8f57ce6856", false, "1e63ae6f6dc94c596fbca08903e9320e89a18abb51deb9a698bfb491455f68d7"),
        Target(77665, "trackHttpRequest", 26826366, 220, "542233000080000000000020", "ba07a4675b2a5935b2c52e998725a2960263853891e824c7aeff023f9193f393", false, "97145ef1caa6898b4952a81f403e42295492d2776a7647ca2345b09668dd7444"),
        Target(78168, "_initialize", 26879438, 71, "7c7133000080000000000020", "ab009aeae23fd07c124eb13158c02121f16f3a7255a9e26922e7e74a0710eb83", false, "d769fd884806fd54df34b4c0620de57c1d0cc304a3e5766945618b106a70a502"),
        Target(78171, "deliverPendingSessions", 26879657, 121, "f47133000080000000000020", "2df798ee4f5d27b88953a9c7fd9b7dc04cf5a98e8f835efac4651f650e771693", false, "8932c787c3b0599bce63c85ff18e9a978989d00e1e7e24e4a10915c43968e720"),
        Target(78173, "attach", 26879798, 120, "447233000080000000000020", "6edbba9c2ab5ed437309a4339a7a7460177e7b63f553cead62055df96195dd8e", false, "29199802cce9b115a809754c179df600ace569addf13405acf6f89d8808520a1"),
        Target(78174, "handleDispatch", 26879918, 192, "6c7233000080000000000020", "74b698998a152bc46e1ae1e6c1a6bf072f5bb01d7a80db63e4a31797fc6e423a", false, "3ff26020cc2b700ed19f894f950656d1f6952b0853df7836b345a1c43efaaf20"),
        Target(78175, "handleStateSettled", 26880110, 188, "947233000080000000000020", "0262b722192b0b47d2a025d5537c22f5015f28845393e5dacf62c6f1f73e6db2", false, "ca49292d87a81490a40c6db033bf78b40f89111c7209628f35baa8fd657daab1"),
        Target(78181, "handleAppStateUpdate", 26881225, 119, "847333000080000000000020", "d97d25c2e04e9a562501052517b65837cf5a6442521f57b916f3230ba5fe1813", false, "b8abd435adc59aeb80cd02927ee13f0a83901af25554ac24b8cc8518d4131f42"),
        Target(78182, "handleConnectionOpenSupplemental", 26881344, 37, "ac7333000080000000000020", "b9d4ed2bd0b6ef613e332df5ee89c211852febe4b24be43252573e8363b2f89b", false, "5571360f64329f0a9f12a58935f56db3216ae5a213aacb5abcb237501edfaa5e"),
        Target(78183, "scheduleReport", 26881381, 69, "d47333000080000000000020", "f1ca0e68f4bd8390901177efe9cf5a1c3f648487aac0efc186c9c9e6d2a5256e", false, "0b13905e2d34cae65caffc9da4d10df2f5d7fd30c9855ec8a22587b1518a1f13"),
        Target(78184, "sendReport", 26881450, 211, "fc7333000080000000000020", "7878e77fff6555c35431fb4d9fc433675dfb51ca6a7ad82828c054d1c75209b7", false, "0282484d0ab0865c2800eab56b0c90b080595c3761d6ce8ac4f68b20f6a1a01a"),
        Target(79816, "handleChannelSelect", 27266642, 337, "b46c34000080000000000020", "042a11777b2141c396cfba90d0c2b92b0b12df08a4a83d9ffe2e9f9a5b348081", false, "b722abe24dfe5547d947ed3bf2af0b7d23bdade5e2d257bc0fd02711c33305bd"),
        Target(79945, "flushDelayLogs", 27293003, 162, "d48134000080000000000020", "3d71cb63cddaaa311ed8f46fad3b9624be278a92a1d6da49b1a1471e74dae8db", false, "d01e2dcf391754115302acd7dca5c085ad5b3f928827377c4948a086a71cd0e4"),
        Target(79946, "onTimersDelayCallback", 27293165, 245, "fc8134000080000000000020", "66770f3d30f832afbba1019c074548ccb7ba4e53dcf1709e00fcfccfb026e8ae", false, "ffdb870c2321624b9e5310c98ef90db0932ce1cefc1a4131102b880317a4bb4f"),
        Target(79947, "setupLibdiscoreTimersMonitor", 27293410, 39, "248234000080000000000020", "5d56ca8ca15123560ab2103f79a624254fd7e6f1b92f82b3c6183be087512d63", false, "635eff884c3c23e9c903eca15fb36d17b3fe75bc10b0b77c4e86c98abc63777c"),
        Target(78164, "trackImageLoadMetric", 26878746, 189, "cc7033000080000000000020", "efa8131f7eecd988d17b9ce23aa1eeddca1d76f2bb58c0134032bed4c9404541", false, "3225c9478dcd2ff877b07ad35b9f217fbe10839906c9ab02b6e6ba776205cb72"),
        Target(122500, "handleImageLoadMetricsBatch", 30931957, 33, "705e3b000080000000000020", "f327d25d9460aa953ed9c4af94daa076ac67c22db4a2477b86ce8dbc0e9b5387", false, "fc83422e135ccbcb78cac4610f1b37efb1c62192001fef3a75b644bbc75bb1f8"),
    )
    val crash = listOf(
        Target(82176, "send", 27560786, 179, "584d35000080000000000020", "8691083eed0383f64d6acebbc4ebe12c2f46c86bf554c2b4d3b71210b572f11e", true, "8412340d79e434d22e9215bf59c9e8824260f47a1e782379f202ef4b27c85377"),
        Target(26262, "initSentry", 17525551, 73, "a8f715000080000000000020", "811622db1b1bc92481e6ef7c61decf82a9f6722dd094b696874ebf640b0381f4", false, "2d7d88f2d12a4367084d9ae0ca4165e2af9d3245ad93393a4ac30b83c9b0f4b6"),
        Target(23392, "addSentryBreadcrumb", 17109062, 96, "7c6214000080000000000020", "1d6944ed3f89e5f5a8f412059fc46c72e3d2685f15de6525eefdadb5813749de", false, "ddedc0ec7813faed07593275dfe0371a282add707930925d763f2d593080b32d"),
        Target(26242, "setUser", 17522192, 104, "78f415000080000000000020", "4d22b5c920faf10ce109621070477a7faccb28e8512774e5d9694ae4f78ecc8f", false, "a0191786fb44e39b22ee0f3029a07fa0c03e9fb9f0fcc993fcbdc03a6c32e430"),
        Target(26243, "clearUser", 17522296, 78, "a0f415000080000000000020", "849c762b68044ccda55bdb0371e606bf11a5163e0213f18a6c557fc77bfba8bf", false, "d52666dbd786539ebd769a202a7fe14c4a249951eb6995fe3ce17d7cf6099edb"),
        Target(26244, "setTags", 17522374, 48, "c8f415000080000000000020", "519c5ff2b5c231a69ab46ba13f59a373cd896c742e234e41ff61814510b152c9", false, "edff66e82868bc69a9ea6471eb1422933dda69d602d3b84274214a93592dfec7"),
        Target(26245, "setExtra", 17522422, 48, "f0f415000080000000000020", "19ca45fa9e43d7bfc89e77505a3085280fac01937357141270f4a6b443cfc5f6", false, "d9da4a08e587c93606d7e7738e43b04bbf9b2e30159533d40bec21ac575d3a91"),
        Target(26246, "captureException", 17522470, 87, "18f515000080000000000020", "e450b267976bf455112cf77b4fd6dabb2c72c1514148715d10fa546fa87796fa", false, "5fa2537114a8a152cc6233aa06529a4c7779c0ac12f77fb49a8598f064fe6b4f"),
        Target(26247, "captureCrash", 17522557, 161, "40f515000080000000000020", "f4c42856dfda20dda123db904141c6015407d91482d77812b2620ff9b2519ebb", false, "ea2611df150c38b6c5a96f18a7799e6609db6ff89c15d839f67fc4866c5395bb"),
        Target(26248, "captureMessage", 17522718, 90, "68f515000080000000000020", "a9a79c61c9cb9044b813a4b5ba1c1624461c05bedb6e2ceb101e206c0aac5ab2", false, "1ebf8472bc203d831dc2df55a3691898af25772b5193e444a0bad76f6f28c8ef"),
        Target(26249, "addFeatureFlag", 17522808, 106, "90f515000080000000000020", "784fe28eab2368a720a6eb3b12eadfe684e0df5c9898f88de13e297cf59abb89", false, "1865ae43c86cb41d5ab6c2653668369fa8133c2b241b2a3723280d945a15e671"),
        Target(26250, "addBreadcrumb", 17522914, 54, "b8f515000080000000000020", "2700d93f00bc12a84c68935b1da2928577adcf61b2b730adfd10b8d1aa316089", false, "29293604b98d75ff56fa41ef2ba4bddc0237584e01a063809a227fd96489f3e9"),
        Target(26256, "getLastCrashReport", 17523215, 35, "b8f615000080000000000020", "0b85e13509711c4e8d65a501ca4cf0e633ee01b7432cc472caeb3a16555b5b3c", true, "c62b15ac93c3fcd00300f2d4be4dce0ea2f2296d642a4f86a1d8184b5d9e53d0"),
        Target(26261, "trackCrash", 17524280, 1271, "80f715000080000000000020", "eb2c30fd1f80cd9a9e3f0758aa18bb76ceec7bca1e159ad8c9be63a57642c9ab", false, "d13e48d22fc5b276ce58b2148e37b2ca2589ba6189a70f0cda4a1a240d427e0e"),
        Target(79948, "init", 27293449, 23, "4c8234000080000000000020", "8e34d8251a5a7442ae380720f83e8759db1662241b39e2fcbaf1a2be6b6310b8", false, "9743eb05da19291d4a76d0dc1df0cf9c7ae1500afc43d4a13a15f2ba8c2c105f"),
    )

    fun rewrite(bytes: ByteArray, targets: List<Target>): ByteArray {
        checkSpec(bytes.size >= 148) { "Truncated Hermes asset" }
        val header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        checkSpec(header.getInt(8) == 98 && header.getInt(32) == bytes.size) { "Invalid HBC98 file header" }
        val inputFooter = MessageDigest.getInstance("SHA-1").apply { update(bytes, 0, bytes.size - 20) }.digest()
        checkSpec(inputFooter.contentEquals(bytes.copyOfRange(bytes.size - 20, bytes.size))) { "Invalid HBC footer" }
        // Validate all targets before changing anything; allow previously selected *other* privacy groups.
        for (target in targets) {
            checkSpec(bytes.copyOfRange(128 + target.id * 12, 140 + target.id * 12)
                .contentEquals(hex(target.header))) { "HBC header changed: ${target.name} #${target.id}" }
            val small = 128 + target.id * 12
            if (target.expandedHeaderHash.isNotEmpty()) {
                val expanded = (((header.getInt(small + 4) ushr 14) and 255) shl 24) or (header.getInt(small) and 0x1ffffff)
                checkSpec(digest(bytes.copyOfRange(expanded, expanded + 40)) == target.expandedHeaderHash) {
                    "HBC expanded header changed: ${target.name} #${target.id}"
                }
            }
            checkSpec(digest(bytes.copyOfRange(target.offset, target.offset + target.size)) == target.sha256) {
                "HBC body changed: ${target.name} #${target.id}"
            }
        }
        val result = bytes.copyOf()
        for (target in targets) {
            val stub = stub(target)
            checkSpec(stub.size <= target.size) { "Stub exceeds target body size: ${target.name} #${target.id}" }
            // Unreachable (opcode 0) padding removes the old body and leaves valid instruction boundaries.
            result.fill(0, target.offset, target.offset + target.size)
            stub.copyInto(result, target.offset)
        }
        // Same length/tables/debug maps; only selected function bodies and the mandatory footer change.
        val footer = MessageDigest.getInstance("SHA-1").apply { update(result, 0, result.size - 20) }.digest()
        footer.copyInto(result, result.size - 20)
        return result
    }
    /**
     * Identical result to [rewrite], applied in place: validates every target first, then only
     * the selected function bodies and the SHA-1 footer are written. Streams the footer hashes
     * instead of loading and copying the whole bundle once per selected privacy group.
     */
    fun apply(file: File, targets: List<Target>) {
        RandomAccessFile(file, "rw").use { raf ->
            val length = raf.length()
            checkSpec(length >= 148) { "Truncated Hermes asset" }
            fun read(offset: Long, size: Int) = ByteArray(size).also { raf.seek(offset); raf.readFully(it) }
            val header = ByteBuffer.wrap(read(0, 128)).order(ByteOrder.LITTLE_ENDIAN)
            checkSpec(header.getInt(8) == 98 && header.getInt(32).toLong() == length) { "Invalid HBC98 file header" }
            checkSpec(streamDigestBytes(file, "SHA-1", length - 20).contentEquals(read(length - 20, 20))) {
                "Invalid HBC footer"
            }
            for (target in targets) {
                val compact = read(128L + target.id * 12L, 12)
                checkSpec(compact.contentEquals(hex(target.header))) { "HBC header changed: ${target.name} #${target.id}" }
                val words = ByteBuffer.wrap(compact).order(ByteOrder.LITTLE_ENDIAN)
                if (target.expandedHeaderHash.isNotEmpty()) {
                    val expanded = (((words.getInt(4) ushr 14) and 255) shl 24) or (words.getInt(0) and 0x1ffffff)
                    checkSpec(digest(read(expanded.toLong(), 40)) == target.expandedHeaderHash) {
                        "HBC expanded header changed: ${target.name} #${target.id}"
                    }
                }
                checkSpec(digest(read(target.offset.toLong(), target.size)) == target.sha256) {
                    "HBC body changed: ${target.name} #${target.id}"
                }
            }
            for (target in targets) {
                val stub = stub(target)
                checkSpec(stub.size <= target.size) { "Stub exceeds target body size: ${target.name} #${target.id}" }
                val body = ByteArray(target.size)
                stub.copyInto(body)
                raf.seek(target.offset.toLong())
                raf.write(body)
            }
            // Same-process writes are visible to the streamed read; no flush to disk needed.
            val footer = streamDigestBytes(file, "SHA-1", length - 20)
            raf.seek(length - 20)
            raf.write(footer)
        }
    }
}
