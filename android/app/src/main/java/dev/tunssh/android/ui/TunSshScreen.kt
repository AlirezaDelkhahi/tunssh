package dev.tunssh.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.tunssh.android.model.AppSettings
import dev.tunssh.android.model.ErrorDTO
import dev.tunssh.android.model.Profile
import dev.tunssh.android.model.StatusDTO
import dev.tunssh.android.model.TunnelProtocol
import dev.tunssh.android.model.TunnelState
import dev.tunssh.android.ui.components.AppBypassDialog
import dev.tunssh.android.ui.components.HostKeyDialog
import dev.tunssh.android.ui.components.LogSheet
import dev.tunssh.android.ui.components.ProfileDialog
import dev.tunssh.android.ui.components.QrScannerDialog
import dev.tunssh.android.ui.components.ServerPickerSheet
import dev.tunssh.android.ui.components.ShareDialog
import dev.tunssh.android.ui.theme.TunSshColors
import kotlinx.coroutines.delay

private val PROFILE_FIXABLE_ERROR_CODES = setOf(
    "ERR_PORT22_TIMEOUT",
    "ERR_DPI_RESET",
    "ERR_CONN_REFUSED",
    "ERR_AUTH_FAILED",
    "ERR_KEY_INVALID",
    "ERR_VLESS_CONFIG",
    "ERR_REALITY_HANDSHAKE",
    "ERR_VLESS_AUTH",
)

@Composable
fun TunSshScreen(
    viewModel: MainViewModel,
    isIgnoringBatteryOptimizations: Boolean,
    pickedPrivateKey: String?,
    onConsumePickedPrivateKey: () -> Unit,
    showQrScanner: Boolean,
    pickedQrLink: String?,
    onConsumePickedQrLink: () -> Unit,
    onRequestScanQrCamera: () -> Unit,
    onRequestPickQrImage: () -> Unit,
    onQrScannedFromCamera: (String) -> Unit,
    onDismissQrScanner: () -> Unit,
    onRequestConnectWithPermissions: (profileId: String) -> Unit,
    onRequestPickPemFile: () -> Unit,
    onRequestIgnoreBatteryOptimizations: () -> Unit,
    onShareViaSystemSheet: (String) -> Unit,
) {
    val profiles by viewModel.profiles.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val status by viewModel.status.collectAsState()
    val hostKeyPrompt by viewModel.hostKeyPrompt.collectAsState()
    val logs by viewModel.logs.collectAsState()
    val unreadAlertCount by viewModel.unreadAlertCount.collectAsState()
    val pendingDeepLink by viewModel.pendingDeepLink.collectAsState()
    val toastMessage by viewModel.toastMessage.collectAsState()

    val snackbarHostState = remember { SnackbarHostState() }

    var isCreatingProfile by remember { mutableStateOf(false) }
    var editingProfileId by remember { mutableStateOf<String?>(null) }
    var shareDialogState by remember { mutableStateOf<Pair<Boolean, String?>>(false to null) }
    var shareSelectedProfileId by remember { mutableStateOf<String?>(null) }
    var scannedShareUri by remember { mutableStateOf<String?>(null) }
    var serverSheetOpen by remember { mutableStateOf(false) }
    var appBypassOpen by remember { mutableStateOf(false) }
    var logsSheetOpen by remember { mutableStateOf(false) }

    val editingProfile = remember(profiles, editingProfileId) {
        editingProfileId?.let { id -> profiles.firstOrNull { it.id == id } }
    }

    LaunchedEffect(toastMessage) {
        val msg = toastMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.consumeToast()
    }

    LaunchedEffect(pendingDeepLink) {
        val link = pendingDeepLink ?: return@LaunchedEffect
        shareSelectedProfileId = settings.selectedProfileId
        shareDialogState = true to link
        viewModel.consumeDeepLink()
    }

    LaunchedEffect(pickedQrLink) {
        val link = pickedQrLink ?: return@LaunchedEffect
        scannedShareUri = link
        if (!shareDialogState.first) {
            shareSelectedProfileId = settings.selectedProfileId
            shareDialogState = true to link
        }
        onConsumePickedQrLink()
    }

    val activeProfile = remember(profiles, settings.selectedProfileId, status.profileId, status.state) {
        val statusId = status.profileId
        if (TunnelState.isActive(status.state) && statusId.isNotBlank()) {
            profiles.firstOrNull { it.id == statusId }
        } else {
            null
        } ?: profiles.firstOrNull { it.id == settings.selectedProfileId } ?: profiles.firstOrNull()
    }

    val isTunnelActive = TunnelState.isActive(status.state)
    val isConnected = status.state == TunnelState.CONNECTED
    val isTransitioning = status.state == TunnelState.CONNECTING || status.state == TunnelState.RECONNECTING
    val isError = status.state == TunnelState.ERROR

    val glowColor by animateColorAsState(
        targetValue = when {
            isConnected -> TunSshColors.GlowConnected
            isTransitioning -> Color(0xFF241C0E)
            isError -> TunSshColors.GlowError
            else -> TunSshColors.GlowIdle
        },
        animationSpec = tween(durationMillis = 550),
        label = "orbital_glow",
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(TunSshColors.BgCanvas)
            .drawBehind {
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(glowColor, TunSshColors.BgCanvas),
                        center = Offset(size.width * 0.5f, size.height * 0.34f),
                        radius = size.maxDimension * 0.65f,
                    ),
                )
            },
    ) {
        Scaffold(
            containerColor = Color.Transparent,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                OrbitalTopBar(
                    unreadAlertCount = unreadAlertCount,
                    onOpenShare = {
                        shareSelectedProfileId = activeProfile?.id
                        shareDialogState = true to null
                    },
                    onOpenLogs = {
                        viewModel.markLogsOpened()
                        logsSheetOpen = true
                    },
                )
            },
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                // Flexible centered Orbital Cockpit
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    if (!isIgnoringBatteryOptimizations && !settings.batteryBannerDismissed) {
                        BatteryOptimizationBanner(
                            onAllow = onRequestIgnoreBatteryOptimizations,
                            onDismiss = { viewModel.dismissBatteryBanner() },
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                    }

                    status.lastError?.let { error ->
                        ErrorDiagnosticCard(
                            error = error,
                            canEditProfile = activeProfile != null && error.code in PROFILE_FIXABLE_ERROR_CODES,
                            onEditProfile = {
                                if (activeProfile != null) {
                                    isCreatingProfile = false
                                    editingProfileId = activeProfile.id
                                }
                            },
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                    }

                    OrbitalPowerHero(
                        status = status,
                        activeProfile = activeProfile,
                        onConnect = {
                            if (activeProfile == null) {
                                editingProfileId = null
                                isCreatingProfile = true
                            } else {
                                onRequestConnectWithPermissions(activeProfile.id)
                            }
                        },
                        onDisconnect = { viewModel.disconnect() },
                    )
                }

                // Bottom Thumb-Zone Dock
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OrbitalRoutingCard(
                        activeProfile = activeProfile,
                        settings = settings,
                        isTunnelActive = isTunnelActive,
                        onToggleBypass = { bypass ->
                            activeProfile?.let { viewModel.toggleBypass(it.id, bypass) }
                        },
                        onToggleIpv6 = { enabled -> viewModel.setEnableIpv6(enabled) },
                        onOpenSplitTunneling = { appBypassOpen = true },
                    )

                    ActiveServerBar(
                        activeProfile = activeProfile,
                        profileCount = profiles.size,
                        onClick = { serverSheetOpen = true },
                    )
                }
            }
        }
    }

    if (serverSheetOpen) {
        ServerPickerSheet(
            profiles = profiles,
            activeProfileId = activeProfile?.id,
            isTunnelActive = isTunnelActive,
            onSelectProfile = { profileId -> viewModel.selectProfile(profileId) },
            onAddProfile = {
                serverSheetOpen = false
                editingProfileId = null
                isCreatingProfile = true
            },
            onOpenShareImport = {
                serverSheetOpen = false
                shareSelectedProfileId = activeProfile?.id
                shareDialogState = true to null
            },
            onEditProfile = { profileId ->
                serverSheetOpen = false
                isCreatingProfile = false
                editingProfileId = profileId
            },
            onShareProfile = { profileId ->
                serverSheetOpen = false
                shareSelectedProfileId = profileId
                shareDialogState = true to null
            },
            onDeleteProfile = { profileId -> viewModel.deleteProfile(profileId) },
            onDismiss = { serverSheetOpen = false },
        )
    }

    if (isCreatingProfile || editingProfile != null) {
        ProfileDialog(
            profile = editingProfile,
            pickedPrivateKey = pickedPrivateKey,
            onConsumePickedPrivateKey = onConsumePickedPrivateKey,
            onRequestPickPemFile = onRequestPickPemFile,
            onClearHostKey = { profileId -> viewModel.clearHostKey(profileId) },
            onParseVlessUri = { uri -> viewModel.parseVlessUri(uri) },
            onDismiss = {
                isCreatingProfile = false
                editingProfileId = null
            },
            onSave = { existingId, name, host, port, username, authType, password, privateKey, keyPassphrase, bypassIranLan, protocol, vlessUuid, vlessConfig ->
                viewModel.saveProfile(
                    existingId = existingId,
                    name = name,
                    host = host,
                    port = port,
                    username = username,
                    authType = authType,
                    password = password,
                    privateKey = privateKey,
                    keyPassphrase = keyPassphrase,
                    bypassIranLan = bypassIranLan,
                    protocol = protocol,
                    vlessUuid = vlessUuid,
                    vlessConfig = vlessConfig,
                ) {
                    isCreatingProfile = false
                    editingProfileId = null
                }
            },
        )
    }

    hostKeyPrompt?.let { prompt ->
        HostKeyDialog(
            prompt = prompt,
            onTrustAndConnect = { viewModel.trustHostKeyAndConnect(it) },
            onForgetAndReconnect = { viewModel.forgetAndReconnect(it) },
            onCancel = { viewModel.cancelHostKeyPrompt() },
            onCopied = { viewModel.showToast("Fingerprint copied") },
        )
    }

    if (shareDialogState.first) {
        ShareDialog(
            profiles = profiles,
            activeProfileId = shareSelectedProfileId ?: activeProfile?.id,
            initialImportUri = shareDialogState.second,
            scannedUri = scannedShareUri,
            onConsumeScannedUri = { scannedShareUri = null },
            onRequestScanQrCamera = onRequestScanQrCamera,
            onRequestPickQrImage = onRequestPickQrImage,
            onInspect = { link -> viewModel.inspectShareLink(link) },
            onExport = { id, pass, plain -> viewModel.exportShareLink(id, pass, plain) },
            onImport = { link, pass, plain -> viewModel.importShareLink(link, pass, plain) },
            onShareViaSystemSheet = onShareViaSystemSheet,
            onCopied = { msg -> viewModel.showToast(msg) },
            onDismiss = {
                scannedShareUri = null
                shareDialogState = false to null
            },
        )
    }

    if (showQrScanner) {
        QrScannerDialog(
            onQrScanned = onQrScannedFromCamera,
            onDismiss = onDismissQrScanner,
        )
    }

    if (appBypassOpen) {
        AppBypassDialog(
            initialExcludedPackages = settings.disallowedPackages,
            onSave = { selected ->
                viewModel.setDisallowedPackages(selected)
                appBypassOpen = false
            },
            onDismiss = { appBypassOpen = false },
        )
    }

    if (logsSheetOpen) {
        LogSheet(
            logs = logs,
            onExportText = { viewModel.exportRedactedLogsText() },
            onClear = { viewModel.clearLogs() },
            onCopied = { viewModel.showToast("Redacted logs copied") },
            onDismiss = { logsSheetOpen = false },
        )
    }
}

@Composable
private fun OrbitalTopBar(
    unreadAlertCount: Int,
    onOpenShare: () -> Unit,
    onOpenLogs: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(horizontal = 20.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = TunSshColors.AccentBlue,
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = "tunssh",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = TunSshColors.TextPrimary,
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Surface(
                color = Color.White.copy(alpha = 0.06f),
                shape = CircleShape,
                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.10f)),
                modifier = Modifier.size(38.dp),
            ) {
                IconButton(onClick = onOpenShare) {
                    Icon(
                        imageVector = Icons.Rounded.QrCodeScanner,
                        contentDescription = "Share or scan QR",
                        tint = TunSshColors.TextPrimary.copy(alpha = 0.85f),
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            BadgedBox(
                badge = {
                    if (unreadAlertCount > 0) {
                        Badge(containerColor = TunSshColors.ErrorRed) {
                            Text(
                                text = if (unreadAlertCount > 99) "99+" else "$unreadAlertCount",
                                color = Color.White,
                            )
                        }
                    }
                },
            ) {
                Surface(
                    color = Color.White.copy(alpha = 0.06f),
                    shape = CircleShape,
                    border = BorderStroke(1.dp, Color.White.copy(alpha = 0.10f)),
                    modifier = Modifier.size(38.dp),
                ) {
                    IconButton(onClick = onOpenLogs) {
                        Icon(
                            imageVector = Icons.Rounded.Terminal,
                            contentDescription = "Diagnostic logs",
                            tint = TunSshColors.TextPrimary.copy(alpha = 0.85f),
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun OrbitalPowerHero(
    status: StatusDTO,
    activeProfile: Profile?,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    var elapsedSeconds by remember { mutableLongStateOf(0L) }
    LaunchedEffect(status.state, status.connectedAtUnix) {
        if (status.state != TunnelState.CONNECTED || status.connectedAtUnix <= 0L) {
            elapsedSeconds = 0L
            return@LaunchedEffect
        }
        while (true) {
            val nowSec = System.currentTimeMillis() / 1000L
            elapsedSeconds = (nowSec - status.connectedAtUnix).coerceAtLeast(0L)
            delay(1000L)
        }
    }

    val isConnected = status.state == TunnelState.CONNECTED
    val isTransitioning = status.state == TunnelState.CONNECTING || status.state == TunnelState.RECONNECTING
    val isError = status.state == TunnelState.ERROR

    val ringColor by animateColorAsState(
        targetValue = when {
            isConnected -> TunSshColors.ConnectedGreen
            isTransitioning -> TunSshColors.WarningAmber
            isError -> TunSshColors.ErrorRed
            else -> TunSshColors.AccentBlue
        },
        animationSpec = tween(durationMillis = 350),
        label = "ring_accent",
    )

    val buttonTopColor by animateColorAsState(
        targetValue = when {
            isConnected -> Color(0xFF16A34A)
            isTransitioning -> Color(0xFFD97706)
            isError -> Color(0xFF7F1D1D)
            else -> Color(0xFF1E293B)
        },
        animationSpec = tween(durationMillis = 350),
        label = "btn_top",
    )

    val buttonBottomColor by animateColorAsState(
        targetValue = when {
            isConnected -> TunSshColors.ConnectedTeal
            isTransitioning -> Color(0xFF92400E)
            isError -> Color(0xFF450A0A)
            else -> TunSshColors.BgSurface
        },
        animationSpec = tween(durationMillis = 350),
        label = "btn_bottom",
    )

    val statusLabel = when (status.state) {
        TunnelState.CONNECTED -> if (status.tunAttached) "CONNECTED • TUN" else "CONNECTED"
        TunnelState.CONNECTING -> "CONNECTING..."
        TunnelState.RECONNECTING -> "RECONNECTING (#${status.attempt.coerceAtLeast(1)})"
        TunnelState.ERROR -> "ACTION REQUIRED"
        else -> "PAUSED"
    }

    val statusTextColor = when {
        isConnected -> Color(0xFF4ADE80)
        isTransitioning -> TunSshColors.WarningAmber
        isError -> TunSshColors.ErrorRed
        else -> TunSshColors.TextMuted
    }

    val subtitleText = when {
        isConnected -> FormatUtils.formatDuration(elapsedSeconds)
        activeProfile == null -> "Tap ring to add a server"
        isTransitioning -> "Tap ring to cancel"
        isError -> "Tap ring to retry"
        else -> "Tap ring to start"
    }

    val buttonLabel = when {
        activeProfile == null -> "Add Server"
        isConnected -> "Stop"
        isTransitioning -> "Cancel"
        isError -> "Retry"
        else -> "Connect"
    }

    val infinite = rememberInfiniteTransition(label = "orbital_pulse")
    val pulseScale by infinite.animateFloat(
        initialValue = 1f,
        targetValue = 1.06f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_scale",
    )
    val pulseAlpha by infinite.animateFloat(
        initialValue = 0.42f,
        targetValue = 0.16f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_alpha",
    )

    val outerScale = if (isConnected || isTransitioning) pulseScale else 1f
    val outerAlpha = if (isConnected || isTransitioning) pulseAlpha else 0.18f
    val innerAlpha = if (isConnected || isTransitioning) 0.42f else 0.24f

    val protocolLabel = when {
        activeProfile?.isVless() == true || status.protocol == TunnelProtocol.VLESS -> "VLESS"
        activeProfile != null -> "SSH"
        else -> "TUN"
    }

    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = statusLabel,
            style = MaterialTheme.typography.labelMedium.copy(
                letterSpacing = 2.sp,
                fontWeight = FontWeight.SemiBold,
            ),
            color = statusTextColor,
        )

        Spacer(modifier = Modifier.height(6.dp))

        Text(
            text = subtitleText,
            style = MaterialTheme.typography.bodyMedium.copy(
                fontFamily = FontFamily.Monospace,
            ),
            color = TunSshColors.TextMuted,
        )

        Spacer(modifier = Modifier.height(22.dp))

        Box(
            modifier = Modifier.size(216.dp),
            contentAlignment = Alignment.Center,
        ) {
            // Outer concentric pulsing ring
            Box(
                modifier = Modifier
                    .size(212.dp)
                    .scale(outerScale)
                    .border(
                        width = 1.dp,
                        color = ringColor.copy(alpha = outerAlpha),
                        shape = CircleShape,
                    ),
            )

            // Inner concentric ring
            Box(
                modifier = Modifier
                    .size(170.dp)
                    .border(
                        width = 1.dp,
                        color = ringColor.copy(alpha = innerAlpha),
                        shape = CircleShape,
                    ),
            )

            // Center interactive power orb
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(132.dp)
                    .clip(CircleShape)
                    .background(
                        brush = Brush.linearGradient(
                            colors = listOf(buttonTopColor, buttonBottomColor),
                        ),
                    )
                    .border(
                        width = 2.dp,
                        color = ringColor,
                        shape = CircleShape,
                    )
                    .clickable(role = Role.Button) {
                        if (isConnected || isTransitioning) {
                            onDisconnect()
                        } else {
                            onConnect()
                        }
                    },
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = buttonLabel,
                        tint = Color.White,
                        modifier = Modifier.size(32.dp),
                    )
                    Text(
                        text = buttonLabel,
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp,
                        ),
                        color = Color.White,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Live Telemetry Pill
        Surface(
            color = Color.White.copy(alpha = 0.06f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.10f)),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(ringColor),
                )
                Text(
                    text = if (isConnected && status.rttMs > 0) "${status.rttMs} ms" else "Standby",
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = TunSshColors.TextPrimary,
                )
                Text(
                    text = "·",
                    style = MaterialTheme.typography.bodySmall,
                    color = TunSshColors.TextSubtle,
                )
                Text(
                    text = protocolLabel,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = TunSshColors.TextMuted,
                )
            }
        }

        if (isConnected || status.rxBytes > 0L || status.txBytes > 0L) {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "↓ ${FormatUtils.formatBytes(status.rxBytes)} (${FormatUtils.formatRate(status.rxRateBps)})   ↑ ${FormatUtils.formatBytes(status.txBytes)} (${FormatUtils.formatRate(status.txRateBps)})",
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                ),
                color = TunSshColors.TextMuted,
            )
        }
    }
}

@Composable
private fun OrbitalRoutingCard(
    activeProfile: Profile?,
    settings: AppSettings,
    isTunnelActive: Boolean,
    onToggleBypass: (Boolean) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onOpenSplitTunneling: () -> Unit,
) {
    Surface(
        color = TunSshColors.BgSurface.copy(alpha = 0.94f),
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, Color.White.copy(alpha = 0.08f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // Bypass Iran & LAN
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Bypass Iran & LAN",
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                        color = TunSshColors.TextPrimary,
                    )
                    Text(
                        text = "Keep local sites direct (live toggle)",
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.TextMuted,
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                Switch(
                    checked = activeProfile?.bypassIranLan ?: true,
                    enabled = activeProfile != null,
                    onCheckedChange = onToggleBypass,
                )
            }

            HorizontalDivider(color = Color.White.copy(alpha = 0.06f))

            // IPv6 Leak Prevention
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "IPv6 Leak Prevention",
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                        color = TunSshColors.TextPrimary,
                    )
                    Text(
                        text = if (isTunnelActive) {
                            "Disconnect to change"
                        } else {
                            "fd98:18::2 DNS guard"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.TextMuted,
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                Switch(
                    checked = settings.enableIpv6,
                    enabled = !isTunnelActive,
                    onCheckedChange = onToggleIpv6,
                )
            }

            HorizontalDivider(color = Color.White.copy(alpha = 0.06f))

            // Per-App Split Tunnel
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenSplitTunneling)
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Per-App Split Tunnel",
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                        color = TunSshColors.TextPrimary,
                    )
                    Text(
                        text = "${settings.disallowedPackages.size} excluded",
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.TextMuted,
                    )
                }
                Text(
                    text = "Edit",
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = TunSshColors.AccentBlue,
                )
            }
        }
    }
}

@Composable
private fun ActiveServerBar(
    activeProfile: Profile?,
    profileCount: Int,
    onClick: () -> Unit,
) {
    Surface(
        color = TunSshColors.BgElevated,
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, Color.White.copy(alpha = 0.12f)),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Surface(
                color = TunSshColors.AccentBlue.copy(alpha = 0.15f),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.size(40.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = when {
                            activeProfile == null -> "+"
                            activeProfile.isVless() -> "VL"
                            else -> "SH"
                        },
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                        ),
                        color = TunSshColors.AccentBlue,
                    )
                }
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = activeProfile?.name ?: "No Server Profile",
                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = TunSshColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = activeProfile?.displaySummary() ?: "Tap to create or import",
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = TunSshColors.TextMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (profileCount > 0) {
                Surface(
                    color = Color.White.copy(alpha = 0.08f),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(
                        text = "$profileCount",
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                        color = TunSshColors.TextMuted,
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
            }

            Icon(
                imageVector = Icons.Rounded.KeyboardArrowUp,
                contentDescription = "Open server picker",
                tint = TunSshColors.TextMuted,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun BatteryOptimizationBanner(
    onAllow: () -> Unit,
    onDismiss: () -> Unit,
) {
    Surface(
        color = TunSshColors.WarningAmber.copy(alpha = 0.12f),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, TunSshColors.WarningAmber.copy(alpha = 0.4f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.BatteryAlert,
                    contentDescription = null,
                    tint = TunSshColors.WarningAmber,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = "Keep Tunnel Alive in Background",
                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = TunSshColors.WarningAmber,
                )
            }
            Text(
                text = "Allow unrestricted battery usage so Android Doze does not suspend your tunnel while the screen is off.",
                style = MaterialTheme.typography.bodySmall,
                color = TunSshColors.TextMuted,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(onClick = onDismiss) {
                    Text("Dismiss", color = TunSshColors.TextMuted)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = onAllow,
                    colors = ButtonDefaults.buttonColors(containerColor = TunSshColors.WarningAmber),
                ) {
                    Text("Allow Unrestricted", color = TunSshColors.BgCanvas)
                }
            }
        }
    }
}

@Composable
private fun ErrorDiagnosticCard(
    error: ErrorDTO,
    canEditProfile: Boolean,
    onEditProfile: () -> Unit,
) {
    Surface(
        color = TunSshColors.ErrorRed.copy(alpha = 0.12f),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, TunSshColors.ErrorRed.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Warning,
                    contentDescription = null,
                    tint = TunSshColors.ErrorRed,
                    modifier = Modifier.size(18.dp),
                )
                Surface(
                    color = TunSshColors.ErrorRed.copy(alpha = 0.2f),
                    shape = RoundedCornerShape(6.dp),
                ) {
                    Text(
                        text = error.code.ifBlank { "ERR_TUNNEL" },
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                        color = TunSshColors.ErrorRed,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            Text(
                text = error.message,
                style = MaterialTheme.typography.bodyMedium,
                color = TunSshColors.TextPrimary,
            )
            if (error.actionHint.isNotBlank()) {
                Text(
                    text = error.actionHint,
                    style = MaterialTheme.typography.bodySmall,
                    color = TunSshColors.TextMuted,
                )
            }
            if (canEditProfile) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    OutlinedButton(onClick = onEditProfile) {
                        Text("Edit Profile")
                    }
                }
            }
        }
    }
}
