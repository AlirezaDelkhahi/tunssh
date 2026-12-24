package dev.tunssh.android.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import dev.tunssh.android.model.AuthType
import dev.tunssh.android.model.HostKeyPinDTO
import dev.tunssh.android.model.ParsedVlessDTO
import dev.tunssh.android.model.Profile
import dev.tunssh.android.model.TunnelProtocol
import dev.tunssh.android.model.VlessConfigDTO
import dev.tunssh.android.ui.theme.TunSshColors
import kotlinx.coroutines.launch

private val QUICK_PORTS = listOf(22, 443, 2053, 8443)
private val VLESS_NETWORKS = listOf("tcp", "xhttp", "ws", "grpc", "httpupgrade")
private val VLESS_SECURITIES = listOf("reality", "tls", "none")

private data class ProfileFormState(
    val protocol: String = TunnelProtocol.SSH,
    val name: String = "",
    val host: String = "",
    val portText: String = "22",
    val username: String = "root",
    val authType: String = AuthType.PASSWORD,
    val password: String = "",
    val showPassword: Boolean = false,
    val privateKey: String = "",
    val keyPassphrase: String = "",
    val showPassphrase: Boolean = false,
    val bypassIranLan: Boolean = true,
    val vlessUriInput: String = "",
    val vlessParseStatus: String? = null,
    val vlessParseBusy: Boolean = false,
    val vlessUuid: String = "",
    val showVlessUuid: Boolean = false,
    val vlessNetwork: String = "tcp",
    val vlessSecurity: String = "reality",
    val vlessFlow: String = "",
    val vlessEncryption: String = "none",
    val vlessSni: String = "",
    val vlessFingerprint: String = "chrome",
    val vlessPublicKey: String = "",
    val vlessShortId: String = "",
    val vlessSpiderX: String = "",
    val vlessAlpnCsv: String = "",
    val vlessHost: String = "",
    val vlessPath: String = "",
    val vlessServiceName: String = "",
    val vlessMode: String = "",
    val vlessAllowInsecure: Boolean = false,
    val vlessEnableUdp: Boolean = true,
    val errorText: String? = null,
) {
    val isVless: Boolean get() = protocol == TunnelProtocol.VLESS

    fun applyParsedVless(parsed: ParsedVlessDTO): ProfileFormState = copy(
        name = parsed.name.ifBlank { name },
        host = parsed.host,
        portText = parsed.port.toString(),
        vlessUuid = parsed.vlessUuid,
        vlessNetwork = parsed.vless.network.ifBlank { "tcp" },
        vlessSecurity = parsed.vless.security.ifBlank { "none" },
        vlessFlow = parsed.vless.flow,
        vlessEncryption = parsed.vless.encryption.ifBlank { "none" },
        vlessSni = parsed.vless.sni,
        vlessFingerprint = parsed.vless.fingerprint.ifBlank { "chrome" },
        vlessPublicKey = parsed.vless.publicKey,
        vlessShortId = parsed.vless.shortId,
        vlessSpiderX = parsed.vless.spiderX,
        vlessAlpnCsv = parsed.vless.alpn.joinToString(","),
        vlessHost = parsed.vless.host,
        vlessPath = parsed.vless.path,
        vlessServiceName = parsed.vless.serviceName,
        vlessMode = parsed.vless.mode,
        vlessAllowInsecure = parsed.vless.allowInsecure,
        vlessEnableUdp = parsed.vless.enableUdp,
        vlessParseStatus = "Parsed ${parsed.host}:${parsed.port}",
        vlessParseBusy = false,
        errorText = null,
    )

    fun toVlessConfig(): VlessConfigDTO = VlessConfigDTO(
        flow = if (vlessNetwork == "tcp") vlessFlow.trim() else "",
        encryption = vlessEncryption.trim().ifBlank { "none" },
        network = vlessNetwork,
        security = vlessSecurity,
        sni = vlessSni.trim(),
        fingerprint = vlessFingerprint.trim(),
        publicKey = vlessPublicKey.trim(),
        shortId = vlessShortId.trim(),
        spiderX = vlessSpiderX.trim(),
        alpn = vlessAlpnCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() },
        host = vlessHost.trim(),
        path = vlessPath.trim(),
        serviceName = vlessServiceName.trim(),
        mode = vlessMode.trim(),
        allowInsecure = vlessAllowInsecure,
        enableUdp = vlessEnableUdp,
    )

    companion object {
        fun from(profile: Profile?): ProfileFormState {
            val vless = profile?.vless ?: VlessConfigDTO()
            return ProfileFormState(
                protocol = if (profile?.isVless() == true) TunnelProtocol.VLESS else TunnelProtocol.SSH,
                name = profile?.name.orEmpty(),
                host = profile?.host.orEmpty(),
                portText = (profile?.port ?: 22).toString(),
                username = profile?.username ?: "root",
                authType = profile?.authType ?: AuthType.PASSWORD,
                bypassIranLan = profile?.bypassIranLan ?: true,
                vlessNetwork = vless.network.ifBlank { "tcp" },
                vlessSecurity = vless.security.ifBlank { "reality" },
                vlessFlow = vless.flow,
                vlessEncryption = vless.encryption.ifBlank { "none" },
                vlessSni = vless.sni,
                vlessFingerprint = vless.fingerprint.ifBlank { "chrome" },
                vlessPublicKey = vless.publicKey,
                vlessShortId = vless.shortId,
                vlessSpiderX = vless.spiderX,
                vlessAlpnCsv = vless.alpn.joinToString(","),
                vlessHost = vless.host,
                vlessPath = vless.path,
                vlessServiceName = vless.serviceName,
                vlessMode = vless.mode,
                vlessAllowInsecure = vless.allowInsecure,
                vlessEnableUdp = vless.enableUdp,
            )
        }
    }
}

@Composable
fun ProfileDialog(
    profile: Profile?,
    pickedPrivateKey: String?,
    onConsumePickedPrivateKey: () -> Unit,
    onRequestPickPemFile: () -> Unit,
    onClearHostKey: (String) -> Unit,
    onParseVlessUri: suspend (String) -> ParsedVlessDTO,
    onDismiss: () -> Unit,
    onSave: (
        existingId: String?,
        name: String,
        host: String,
        port: Int,
        username: String,
        authType: String,
        password: String,
        privateKey: String,
        keyPassphrase: String,
        bypassIranLan: Boolean,
        protocol: String,
        vlessUuid: String,
        vlessConfig: VlessConfigDTO?,
    ) -> Unit,
) {
    val isEditing = profile != null
    val scope = rememberCoroutineScope()
    var form by remember(profile?.id) { mutableStateOf(ProfileFormState.from(profile)) }

    LaunchedEffect(pickedPrivateKey) {
        if (!pickedPrivateKey.isNullOrBlank()) {
            form = form.copy(
                protocol = TunnelProtocol.SSH,
                authType = AuthType.KEY,
                privateKey = pickedPrivateKey,
            )
            onConsumePickedPrivateKey()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = TunSshColors.BgSurface,
        title = {
            Text(
                text = if (isEditing) "Edit Server Profile" else "New Server Profile",
                color = TunSshColors.TextPrimary,
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ProfileProtocolSelector(
                    isVless = form.isVless,
                    onSelectSsh = {
                        form = form.copy(
                            protocol = TunnelProtocol.SSH,
                            portText = if (!isEditing && form.portText == "443") "22" else form.portText,
                            errorText = null,
                        )
                    },
                    onSelectVless = {
                        form = form.copy(
                            protocol = TunnelProtocol.VLESS,
                            portText = if (!isEditing && form.portText == "22") "443" else form.portText,
                            errorText = null,
                        )
                    },
                )

                if (form.isVless) {
                    VlessQuickPasteCard(
                        uriInput = form.vlessUriInput,
                        status = form.vlessParseStatus,
                        busy = form.vlessParseBusy,
                        onUriChange = {
                            form = form.copy(vlessUriInput = it, vlessParseStatus = null)
                        },
                        onParseClick = {
                            val raw = form.vlessUriInput.trim()
                            form = form.copy(vlessParseBusy = true, vlessParseStatus = null, errorText = null)
                            scope.launch {
                                runCatching { onParseVlessUri(raw) }
                                    .onSuccess { parsed -> form = form.applyParsedVless(parsed) }
                                    .onFailure { err ->
                                        form = form.copy(
                                            vlessParseBusy = false,
                                            vlessParseStatus = err.message ?: "Invalid vless:// URI",
                                        )
                                    }
                            }
                        },
                    )
                }

                CommonEndpointFields(
                    form = form,
                    onChange = { form = it },
                )

                if (form.isVless) {
                    VlessFieldsSection(
                        form = form,
                        isEditingExistingVless = isEditing && profile?.isVless() == true,
                        onChange = { form = it },
                    )
                } else {
                    SshFieldsSection(
                        form = form,
                        isEditingExistingSsh = isEditing && profile?.isVless() == false,
                        isEditingExistingKey = isEditing && profile?.isVless() == false && profile.authType == AuthType.KEY,
                        onRequestPickPemFile = onRequestPickPemFile,
                        onChange = { form = it },
                    )
                }

                BypassIranLanRow(
                    checked = form.bypassIranLan,
                    onCheckedChange = { form = form.copy(bypassIranLan = it) },
                )

                val pinned = profile?.pinnedHostKey
                if (!form.isVless && profile != null && pinned != null) {
                    PinnedHostKeyCard(
                        pin = pinned,
                        onClear = { onClearHostKey(profile.id) },
                    )
                }

                form.errorText?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.ErrorRed,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val error = validateAndSubmitProfile(form, profile, onSave)
                    if (error != null) {
                        form = form.copy(errorText = error)
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = TunSshColors.AccentBlue),
            ) {
                Text(if (isEditing) "Save" else "Create")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = TunSshColors.TextMuted)
            }
        },
    )
}

private fun validateAndSubmitProfile(
    form: ProfileFormState,
    profile: Profile?,
    onSave: (
        existingId: String?,
        name: String,
        host: String,
        port: Int,
        username: String,
        authType: String,
        password: String,
        privateKey: String,
        keyPassphrase: String,
        bypassIranLan: Boolean,
        protocol: String,
        vlessUuid: String,
        vlessConfig: VlessConfigDTO?,
    ) -> Unit,
): String? {
    val isEditing = profile != null
    val trimmedHost = form.host.trim()
    val parsedPort = form.portText.toIntOrNull()
    if (trimmedHost.isEmpty()) return "Server host is required."
    if (parsedPort == null || parsedPort !in 1..65535) return "Port must be between 1 and 65535."

    val resolvedName = form.name.trim().ifBlank { "$trimmedHost:$parsedPort" }
    if (form.isVless) {
        val uuidTrimmed = form.vlessUuid.trim()
        val needsUuid = !isEditing || profile?.isVless() != true
        if (needsUuid && uuidTrimmed.isEmpty()) return "VLESS UUID is required."
        if (form.vlessSecurity == "reality" && form.vlessPublicKey.isBlank()) {
            return "Reality public key (pbk) is required."
        }
        if (form.vlessSecurity == "reality" && form.vlessSni.isBlank()) {
            return "SNI is required for Reality."
        }
        onSave(
            profile?.id,
            resolvedName,
            trimmedHost,
            parsedPort,
            "",
            AuthType.PASSWORD,
            "",
            "",
            "",
            form.bypassIranLan,
            TunnelProtocol.VLESS,
            uuidTrimmed,
            form.toVlessConfig(),
        )
        return null
    }

    val trimmedUser = form.username.trim()
    if (trimmedUser.isEmpty()) return "Username is required."
    val needsKey = form.authType == AuthType.KEY &&
        form.privateKey.isBlank() &&
        (!isEditing || profile?.isVless() == true || profile?.authType != AuthType.KEY)
    if (needsKey) return "Paste or import a PEM/OpenSSH private key."

    onSave(
        profile?.id,
        resolvedName,
        trimmedHost,
        parsedPort,
        trimmedUser,
        form.authType,
        form.password,
        form.privateKey,
        form.keyPassphrase,
        form.bypassIranLan,
        TunnelProtocol.SSH,
        "",
        null,
    )
    return null
}

@Composable
private fun ProfileProtocolSelector(
    isVless: Boolean,
    onSelectSsh: () -> Unit,
    onSelectVless: () -> Unit,
) {
    val chipColors = FilterChipDefaults.filterChipColors(
        selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
        selectedLabelColor = TunSshColors.AccentBlue,
    )
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = "Protocol",
            style = MaterialTheme.typography.labelMedium,
            color = TunSshColors.TextMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(
                selected = !isVless,
                onClick = onSelectSsh,
                label = { Text("SSH") },
                colors = chipColors,
                modifier = Modifier.weight(1f),
            )
            FilterChip(
                selected = isVless,
                onClick = onSelectVless,
                label = { Text("VLESS") },
                colors = chipColors,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun VlessQuickPasteCard(
    uriInput: String,
    status: String?,
    busy: Boolean,
    onUriChange: (String) -> Unit,
    onParseClick: () -> Unit,
) {
    Surface(
        color = TunSshColors.BgInset,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = uriInput,
                onValueChange = onUriChange,
                label = { Text("Quick Paste vless:// URI") },
                placeholder = { Text("vless://uuid@host:443?...") },
                minLines = 2,
                maxLines = 3,
                textStyle = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = status.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (status?.startsWith("Parsed") == true) {
                        TunSshColors.ConnectedGreen
                    } else {
                        TunSshColors.ErrorRed
                    },
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                FilledTonalButton(
                    enabled = !busy && uriInput.isNotBlank(),
                    onClick = onParseClick,
                ) {
                    Text(if (busy) "Parsing..." else "Parse URI")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CommonEndpointFields(
    form: ProfileFormState,
    onChange: (ProfileFormState) -> Unit,
) {
    val chipColors = FilterChipDefaults.filterChipColors(
        selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
        selectedLabelColor = TunSshColors.AccentBlue,
    )
    OutlinedTextField(
        value = form.name,
        onValueChange = { onChange(form.copy(name = it)) },
        label = { Text("Profile Name") },
        placeholder = { Text(if (form.isVless) "e.g. Paris Reality" else "e.g. Germany VPS") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )

    OutlinedTextField(
        value = form.host,
        onValueChange = { onChange(form.copy(host = it, errorText = null)) },
        label = { Text("Server Host or IP") },
        placeholder = { Text("vpn.example.com") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(
            value = form.portText,
            onValueChange = { next ->
                if (next.length <= 5 && next.all { it.isDigit() }) {
                    onChange(form.copy(portText = next, errorText = null))
                }
            },
            label = { Text(if (form.isVless) "VLESS Port" else "SSH Port") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth(),
        )

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            QUICK_PORTS.forEach { qp ->
                FilterChip(
                    selected = form.portText == qp.toString(),
                    onClick = { onChange(form.copy(portText = qp.toString())) },
                    label = { Text(":$qp") },
                    colors = chipColors,
                )
            }
        }
    }
}

@Composable
private fun VlessFieldsSection(
    form: ProfileFormState,
    isEditingExistingVless: Boolean,
    onChange: (ProfileFormState) -> Unit,
) {
    val chipColors = FilterChipDefaults.filterChipColors(
        selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
        selectedLabelColor = TunSshColors.AccentBlue,
    )

    OutlinedTextField(
        value = form.vlessUuid,
        onValueChange = { onChange(form.copy(vlessUuid = it, errorText = null)) },
        label = { Text("UUID") },
        placeholder = {
            Text(
                if (isEditingExistingVless) {
                    "Leave blank to keep saved UUID"
                } else {
                    "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                },
            )
        },
        singleLine = true,
        visualTransformation = if (form.showVlessUuid) {
            VisualTransformation.None
        } else {
            PasswordVisualTransformation()
        },
        trailingIcon = {
            IconButton(onClick = { onChange(form.copy(showVlessUuid = !form.showVlessUuid)) }) {
                Icon(
                    imageVector = if (form.showVlessUuid) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = "Toggle UUID visibility",
                )
            }
        },
        modifier = Modifier.fillMaxWidth(),
    )

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Transport", style = MaterialTheme.typography.labelMedium, color = TunSshColors.TextMuted)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            VLESS_NETWORKS.forEach { net ->
                FilterChip(
                    selected = form.vlessNetwork == net,
                    onClick = { onChange(form.copy(vlessNetwork = net)) },
                    label = { Text(net) },
                    colors = chipColors,
                )
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Security", style = MaterialTheme.typography.labelMedium, color = TunSshColors.TextMuted)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            VLESS_SECURITIES.forEach { sec ->
                FilterChip(
                    selected = form.vlessSecurity == sec,
                    onClick = { onChange(form.copy(vlessSecurity = sec, errorText = null)) },
                    label = { Text(sec) },
                    colors = chipColors,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }

    VlessTransportFields(form = form, onChange = onChange)
    VlessSecurityFields(form = form, onChange = onChange)

    Surface(
        color = TunSshColors.BgInset,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Enable UDP Forwarding", style = MaterialTheme.typography.bodyMedium, color = TunSshColors.TextPrimary)
                Text(
                    "Forward non-DNS UDP traffic over VLESS (QUIC/443 auto-rejected on Vision & XHTTP)",
                    style = MaterialTheme.typography.bodySmall,
                    color = TunSshColors.TextMuted,
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Switch(
                checked = form.vlessEnableUdp,
                onCheckedChange = { onChange(form.copy(vlessEnableUdp = it)) },
            )
        }
    }
}

@Composable
private fun VlessTransportFields(
    form: ProfileFormState,
    onChange: (ProfileFormState) -> Unit,
) {
    when (form.vlessNetwork) {
        "tcp" -> {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = form.vlessFlow,
                    onValueChange = { onChange(form.copy(vlessFlow = it)) },
                    label = { Text("Flow (Optional)") },
                    placeholder = { Text("xtls-rprx-vision") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = form.vlessFlow.isBlank(),
                        onClick = { onChange(form.copy(vlessFlow = "")) },
                        label = { Text("none") },
                    )
                    FilterChip(
                        selected = form.vlessFlow == "xtls-rprx-vision",
                        onClick = { onChange(form.copy(vlessFlow = "xtls-rprx-vision")) },
                        label = { Text("xtls-rprx-vision") },
                    )
                }
            }
        }
        "ws", "httpupgrade", "xhttp" -> {
            OutlinedTextField(
                value = form.vlessHost,
                onValueChange = { onChange(form.copy(vlessHost = it)) },
                label = { Text("Host Header (Optional)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessPath,
                onValueChange = { onChange(form.copy(vlessPath = it)) },
                label = { Text("Path (Optional)") },
                placeholder = { Text("/") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (form.vlessNetwork == "xhttp") {
                OutlinedTextField(
                    value = form.vlessMode,
                    onValueChange = { onChange(form.copy(vlessMode = it)) },
                    label = { Text("XHTTP Mode (Optional)") },
                    placeholder = { Text("auto, packet-up, stream-up, stream-one") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        "grpc" -> {
            OutlinedTextField(
                value = form.vlessServiceName,
                onValueChange = { onChange(form.copy(vlessServiceName = it)) },
                label = { Text("gRPC Service Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun VlessSecurityFields(
    form: ProfileFormState,
    onChange: (ProfileFormState) -> Unit,
) {
    when (form.vlessSecurity) {
        "reality" -> {
            OutlinedTextField(
                value = form.vlessSni,
                onValueChange = { onChange(form.copy(vlessSni = it, errorText = null)) },
                label = { Text("SNI (Server Name)") },
                placeholder = { Text("www.microsoft.com") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessFingerprint,
                onValueChange = { onChange(form.copy(vlessFingerprint = it)) },
                label = { Text("Fingerprint") },
                placeholder = { Text("chrome") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessPublicKey,
                onValueChange = { onChange(form.copy(vlessPublicKey = it, errorText = null)) },
                label = { Text("Reality Public Key (pbk)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessShortId,
                onValueChange = { onChange(form.copy(vlessShortId = it)) },
                label = { Text("Short ID (sid, Optional)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessSpiderX,
                onValueChange = { onChange(form.copy(vlessSpiderX = it)) },
                label = { Text("SpiderX (spx, Optional)") },
                placeholder = { Text("/") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        "tls" -> {
            OutlinedTextField(
                value = form.vlessSni,
                onValueChange = { onChange(form.copy(vlessSni = it)) },
                label = { Text("SNI (Optional)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessFingerprint,
                onValueChange = { onChange(form.copy(vlessFingerprint = it)) },
                label = { Text("Fingerprint (Optional)") },
                placeholder = { Text("chrome") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = form.vlessAlpnCsv,
                onValueChange = { onChange(form.copy(vlessAlpnCsv = it)) },
                label = { Text("ALPN (comma-separated, Optional)") },
                placeholder = { Text("h2,http/1.1") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Surface(
                color = TunSshColors.BgInset,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Allow Insecure TLS", style = MaterialTheme.typography.bodyMedium, color = TunSshColors.TextPrimary)
                        Text(
                            "Skip server certificate verification (not recommended)",
                            style = MaterialTheme.typography.bodySmall,
                            color = TunSshColors.TextMuted,
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Switch(
                        checked = form.vlessAllowInsecure,
                        onCheckedChange = { onChange(form.copy(vlessAllowInsecure = it)) },
                    )
                }
            }
        }
    }
}

@Composable
private fun SshFieldsSection(
    form: ProfileFormState,
    isEditingExistingSsh: Boolean,
    isEditingExistingKey: Boolean,
    onRequestPickPemFile: () -> Unit,
    onChange: (ProfileFormState) -> Unit,
) {
    OutlinedTextField(
        value = form.username,
        onValueChange = { onChange(form.copy(username = it, errorText = null)) },
        label = { Text("Username") },
        placeholder = { Text("root") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Authentication", style = MaterialTheme.typography.labelMedium, color = TunSshColors.TextMuted)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(
                selected = form.authType == AuthType.PASSWORD,
                onClick = { onChange(form.copy(authType = AuthType.PASSWORD)) },
                leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(16.dp)) },
                label = { Text("Password") },
                modifier = Modifier.weight(1f),
            )
            FilterChip(
                selected = form.authType == AuthType.KEY,
                onClick = { onChange(form.copy(authType = AuthType.KEY)) },
                leadingIcon = { Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
                label = { Text("Private Key") },
                modifier = Modifier.weight(1f),
            )
        }
    }

    if (form.authType == AuthType.PASSWORD) {
        OutlinedTextField(
            value = form.password,
            onValueChange = { onChange(form.copy(password = it)) },
            label = { Text("SSH Password") },
            placeholder = {
                Text(if (isEditingExistingSsh) "Leave blank to keep saved password" else "Enter password")
            },
            singleLine = true,
            visualTransformation = if (form.showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { onChange(form.copy(showPassword = !form.showPassword)) }) {
                    Icon(
                        imageVector = if (form.showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = "Toggle password visibility",
                    )
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )
    } else {
        OutlinedButton(onClick = onRequestPickPemFile, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
            Text("Import .pem / OpenSSH Key File")
        }

        OutlinedTextField(
            value = form.privateKey,
            onValueChange = { onChange(form.copy(privateKey = it)) },
            label = { Text("Private Key (PEM / OpenSSH)") },
            placeholder = {
                Text(
                    if (isEditingExistingKey) {
                        "Leave blank to keep saved private key"
                    } else {
                        "-----BEGIN OPENSSH PRIVATE KEY-----"
                    },
                )
            },
            minLines = 3,
            maxLines = 5,
            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth(),
        )

        OutlinedTextField(
            value = form.keyPassphrase,
            onValueChange = { onChange(form.copy(keyPassphrase = it)) },
            label = { Text("Key Passphrase (Optional)") },
            placeholder = {
                Text(
                    if (isEditingExistingKey) {
                        "Leave blank to keep existing passphrase"
                    } else {
                        "Empty if key is unencrypted"
                    },
                )
            },
            singleLine = true,
            visualTransformation = if (form.showPassphrase) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { onChange(form.copy(showPassphrase = !form.showPassphrase)) }) {
                    Icon(
                        imageVector = if (form.showPassphrase) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = "Toggle passphrase visibility",
                    )
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun BypassIranLanRow(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Surface(
        color = TunSshColors.BgInset,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Bypass Iran & LAN", style = MaterialTheme.typography.bodyMedium, color = TunSshColors.TextPrimary)
                Text(
                    "Keep domestic Iranian sites & local network direct",
                    style = MaterialTheme.typography.bodySmall,
                    color = TunSshColors.TextMuted,
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
    }
}

@Composable
private fun PinnedHostKeyCard(
    pin: HostKeyPinDTO,
    onClear: () -> Unit,
) {
    Surface(
        color = TunSshColors.BgInset,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.VerifiedUser,
                    contentDescription = null,
                    tint = TunSshColors.ConnectedGreen,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Column {
                    Text(
                        text = "Pinned Host Key (${pin.algorithm})",
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.TextPrimary,
                    )
                    Text(
                        text = pin.sha256,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = TunSshColors.TextMuted,
                        maxLines = 1,
                    )
                }
            }
            TextButton(onClick = onClear) {
                Text("Clear", color = TunSshColors.WarningAmber)
            }
        }
    }
}
