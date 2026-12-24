package dev.tunssh.android.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import dev.tunssh.android.model.ParsedVlessDTO
import dev.tunssh.android.model.Profile
import dev.tunssh.android.model.TunnelProtocol
import dev.tunssh.android.model.VlessConfigDTO
import dev.tunssh.android.ui.theme.TunSshColors
import kotlinx.coroutines.launch

private val QUICK_PORTS = listOf(22, 443, 2053, 8443)
private val VLESS_NETWORKS = listOf("tcp", "xhttp", "ws", "grpc", "httpupgrade")
private val VLESS_SECURITIES = listOf("reality", "tls", "none")

@OptIn(ExperimentalLayoutApi::class)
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
    val initialVless = profile?.vless ?: VlessConfigDTO()

    var protocol by remember(profile?.id) {
        mutableStateOf(
            if (profile?.isVless() == true) TunnelProtocol.VLESS else TunnelProtocol.SSH,
        )
    }
    var name by remember(profile?.id) { mutableStateOf(profile?.name.orEmpty()) }
    var host by remember(profile?.id) { mutableStateOf(profile?.host.orEmpty()) }
    var portText by remember(profile?.id) { mutableStateOf((profile?.port ?: 22).toString()) }
    var username by remember(profile?.id) { mutableStateOf(profile?.username ?: "root") }
    var authType by remember(profile?.id) { mutableStateOf(profile?.authType ?: AuthType.PASSWORD) }
    var password by remember(profile?.id) { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var privateKey by remember(profile?.id) { mutableStateOf("") }
    var keyPassphrase by remember(profile?.id) { mutableStateOf("") }
    var showPassphrase by remember { mutableStateOf(false) }
    var bypassIranLan by remember(profile?.id) { mutableStateOf(profile?.bypassIranLan ?: true) }

    // VLESS fields
    var vlessUriInput by remember(profile?.id) { mutableStateOf("") }
    var vlessParseStatus by remember(profile?.id) { mutableStateOf<String?>(null) }
    var vlessParseBusy by remember { mutableStateOf(false) }
    var vlessUuid by remember(profile?.id) { mutableStateOf("") }
    var showVlessUuid by remember { mutableStateOf(false) }
    var vlessNetwork by remember(profile?.id) { mutableStateOf(initialVless.network.ifBlank { "tcp" }) }
    var vlessSecurity by remember(profile?.id) { mutableStateOf(initialVless.security.ifBlank { "reality" }) }
    var vlessFlow by remember(profile?.id) { mutableStateOf(initialVless.flow) }
    var vlessEncryption by remember(profile?.id) { mutableStateOf(initialVless.encryption.ifBlank { "none" }) }
    var vlessSni by remember(profile?.id) { mutableStateOf(initialVless.sni) }
    var vlessFingerprint by remember(profile?.id) { mutableStateOf(initialVless.fingerprint.ifBlank { "chrome" }) }
    var vlessPublicKey by remember(profile?.id) { mutableStateOf(initialVless.publicKey) }
    var vlessShortId by remember(profile?.id) { mutableStateOf(initialVless.shortId) }
    var vlessSpiderX by remember(profile?.id) { mutableStateOf(initialVless.spiderX) }
    var vlessAlpnCsv by remember(profile?.id) { mutableStateOf(initialVless.alpn.joinToString(",")) }
    var vlessHost by remember(profile?.id) { mutableStateOf(initialVless.host) }
    var vlessPath by remember(profile?.id) { mutableStateOf(initialVless.path) }
    var vlessServiceName by remember(profile?.id) { mutableStateOf(initialVless.serviceName) }
    var vlessMode by remember(profile?.id) { mutableStateOf(initialVless.mode) }
    var vlessAllowInsecure by remember(profile?.id) { mutableStateOf(initialVless.allowInsecure) }
    var vlessEnableUdp by remember(profile?.id) { mutableStateOf(initialVless.enableUdp) }

    var errorText by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(pickedPrivateKey) {
        if (!pickedPrivateKey.isNullOrBlank()) {
            protocol = TunnelProtocol.SSH
            authType = AuthType.KEY
            privateKey = pickedPrivateKey
            onConsumePickedPrivateKey()
        }
    }

    val isVless = protocol == TunnelProtocol.VLESS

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
                            onClick = {
                                protocol = TunnelProtocol.SSH
                                if (!isEditing && portText == "443") portText = "22"
                                errorText = null
                            },
                            label = { Text("SSH") },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
                                selectedLabelColor = TunSshColors.AccentBlue,
                            ),
                            modifier = Modifier.weight(1f),
                        )
                        FilterChip(
                            selected = isVless,
                            onClick = {
                                protocol = TunnelProtocol.VLESS
                                if (!isEditing && portText == "22") portText = "443"
                                errorText = null
                            },
                            label = { Text("VLESS") },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
                                selectedLabelColor = TunSshColors.AccentBlue,
                            ),
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                if (isVless) {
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
                                value = vlessUriInput,
                                onValueChange = {
                                    vlessUriInput = it
                                    vlessParseStatus = null
                                },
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
                                    text = vlessParseStatus.orEmpty(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (vlessParseStatus?.startsWith("Parsed") == true) {
                                        TunSshColors.ConnectedGreen
                                    } else {
                                        TunSshColors.ErrorRed
                                    },
                                    modifier = Modifier.weight(1f),
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                FilledTonalButton(
                                    enabled = !vlessParseBusy && vlessUriInput.isNotBlank(),
                                    onClick = {
                                        vlessParseBusy = true
                                        vlessParseStatus = null
                                        errorText = null
                                        scope.launch {
                                            runCatching {
                                                onParseVlessUri(vlessUriInput.trim())
                                            }.onSuccess { parsed ->
                                                if (parsed.name.isNotBlank()) name = parsed.name
                                                host = parsed.host
                                                portText = parsed.port.toString()
                                                vlessUuid = parsed.vlessUuid
                                                vlessNetwork = parsed.vless.network.ifBlank { "tcp" }
                                                vlessSecurity = parsed.vless.security.ifBlank { "none" }
                                                vlessFlow = parsed.vless.flow
                                                vlessEncryption = parsed.vless.encryption.ifBlank { "none" }
                                                vlessSni = parsed.vless.sni
                                                vlessFingerprint = parsed.vless.fingerprint.ifBlank { "chrome" }
                                                vlessPublicKey = parsed.vless.publicKey
                                                vlessShortId = parsed.vless.shortId
                                                vlessSpiderX = parsed.vless.spiderX
                                                vlessAlpnCsv = parsed.vless.alpn.joinToString(",")
                                                vlessHost = parsed.vless.host
                                                vlessPath = parsed.vless.path
                                                vlessServiceName = parsed.vless.serviceName
                                                vlessMode = parsed.vless.mode
                                                vlessAllowInsecure = parsed.vless.allowInsecure
                                                vlessEnableUdp = parsed.vless.enableUdp
                                                vlessParseStatus = "Parsed ${parsed.host}:${parsed.port}"
                                            }.onFailure { err ->
                                                vlessParseStatus = err.message ?: "Invalid vless:// URI"
                                            }
                                            vlessParseBusy = false
                                        }
                                    },
                                ) {
                                    Text(if (vlessParseBusy) "Parsing..." else "Parse URI")
                                }
                            }
                        }
                    }
                }

                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Profile Name") },
                    placeholder = { Text(if (isVless) "e.g. Paris Reality" else "e.g. Germany VPS") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = host,
                    onValueChange = {
                        host = it
                        errorText = null
                    },
                    label = { Text("Server Host or IP") },
                    placeholder = { Text("vpn.example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = portText,
                        onValueChange = { next ->
                            if (next.length <= 5 && next.all { it.isDigit() }) {
                                portText = next
                                errorText = null
                            }
                        },
                        label = { Text(if (isVless) "VLESS Port" else "SSH Port") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth(),
                    )

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        QUICK_PORTS.forEach { qp ->
                            val selected = portText == qp.toString()
                            FilterChip(
                                selected = selected,
                                onClick = { portText = qp.toString() },
                                label = { Text(":$qp") },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
                                    selectedLabelColor = TunSshColors.AccentBlue,
                                ),
                            )
                        }
                    }
                }

                if (isVless) {
                    OutlinedTextField(
                        value = vlessUuid,
                        onValueChange = {
                            vlessUuid = it
                            errorText = null
                        },
                        label = { Text("UUID") },
                        placeholder = {
                            Text(
                                if (isEditing && profile?.isVless() == true) {
                                    "Leave blank to keep saved UUID"
                                } else {
                                    "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                                },
                            )
                        },
                        singleLine = true,
                        visualTransformation = if (showVlessUuid) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { showVlessUuid = !showVlessUuid }) {
                                Icon(
                                    imageVector = if (showVlessUuid) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = "Toggle UUID visibility",
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Transport",
                            style = MaterialTheme.typography.labelMedium,
                            color = TunSshColors.TextMuted,
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            VLESS_NETWORKS.forEach { net ->
                                FilterChip(
                                    selected = vlessNetwork == net,
                                    onClick = { vlessNetwork = net },
                                    label = { Text(net) },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
                                        selectedLabelColor = TunSshColors.AccentBlue,
                                    ),
                                )
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Security",
                            style = MaterialTheme.typography.labelMedium,
                            color = TunSshColors.TextMuted,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            VLESS_SECURITIES.forEach { sec ->
                                FilterChip(
                                    selected = vlessSecurity == sec,
                                    onClick = {
                                        vlessSecurity = sec
                                        errorText = null
                                    },
                                    label = { Text(sec) },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = TunSshColors.AccentBlue.copy(alpha = 0.2f),
                                        selectedLabelColor = TunSshColors.AccentBlue,
                                    ),
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }

                    if (vlessNetwork == "tcp") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedTextField(
                                value = vlessFlow,
                                onValueChange = { vlessFlow = it },
                                label = { Text("Flow (Optional)") },
                                placeholder = { Text("xtls-rprx-vision") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = vlessFlow.isBlank(),
                                    onClick = { vlessFlow = "" },
                                    label = { Text("none") },
                                )
                                FilterChip(
                                    selected = vlessFlow == "xtls-rprx-vision",
                                    onClick = { vlessFlow = "xtls-rprx-vision" },
                                    label = { Text("xtls-rprx-vision") },
                                )
                            }
                        }
                    }

                    if (vlessNetwork in setOf("ws", "httpupgrade", "xhttp")) {
                        OutlinedTextField(
                            value = vlessHost,
                            onValueChange = { vlessHost = it },
                            label = { Text("Host Header (Optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessPath,
                            onValueChange = { vlessPath = it },
                            label = { Text("Path (Optional)") },
                            placeholder = { Text("/") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (vlessNetwork == "xhttp") {
                            OutlinedTextField(
                                value = vlessMode,
                                onValueChange = { vlessMode = it },
                                label = { Text("XHTTP Mode (Optional)") },
                                placeholder = { Text("auto, packet-up, stream-up, stream-one") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }

                    if (vlessNetwork == "grpc") {
                        OutlinedTextField(
                            value = vlessServiceName,
                            onValueChange = { vlessServiceName = it },
                            label = { Text("gRPC Service Name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    if (vlessSecurity == "reality") {
                        OutlinedTextField(
                            value = vlessSni,
                            onValueChange = {
                                vlessSni = it
                                errorText = null
                            },
                            label = { Text("SNI (Server Name)") },
                            placeholder = { Text("www.microsoft.com") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessFingerprint,
                            onValueChange = { vlessFingerprint = it },
                            label = { Text("Fingerprint") },
                            placeholder = { Text("chrome") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessPublicKey,
                            onValueChange = {
                                vlessPublicKey = it
                                errorText = null
                            },
                            label = { Text("Reality Public Key (pbk)") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessShortId,
                            onValueChange = { vlessShortId = it },
                            label = { Text("Short ID (sid, Optional)") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessSpiderX,
                            onValueChange = { vlessSpiderX = it },
                            label = { Text("SpiderX (spx, Optional)") },
                            placeholder = { Text("/") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else if (vlessSecurity == "tls") {
                        OutlinedTextField(
                            value = vlessSni,
                            onValueChange = { vlessSni = it },
                            label = { Text("SNI (Optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessFingerprint,
                            onValueChange = { vlessFingerprint = it },
                            label = { Text("Fingerprint (Optional)") },
                            placeholder = { Text("chrome") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = vlessAlpnCsv,
                            onValueChange = { vlessAlpnCsv = it },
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
                                    Text(
                                        text = "Allow Insecure TLS",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = TunSshColors.TextPrimary,
                                    )
                                    Text(
                                        text = "Skip server certificate verification (not recommended)",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TunSshColors.TextMuted,
                                    )
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                Switch(
                                    checked = vlessAllowInsecure,
                                    onCheckedChange = { vlessAllowInsecure = it },
                                )
                            }
                        }
                    }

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
                                Text(
                                    text = "Enable UDP Forwarding",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = TunSshColors.TextPrimary,
                                )
                                Text(
                                    text = "Forward non-DNS UDP traffic over VLESS (QUIC/443 auto-rejected on Vision & XHTTP)",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TunSshColors.TextMuted,
                                )
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            Switch(
                                checked = vlessEnableUdp,
                                onCheckedChange = { vlessEnableUdp = it },
                            )
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = username,
                        onValueChange = {
                            username = it
                            errorText = null
                        },
                        label = { Text("Username") },
                        placeholder = { Text("root") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Authentication",
                            style = MaterialTheme.typography.labelMedium,
                            color = TunSshColors.TextMuted,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilterChip(
                                selected = authType == AuthType.PASSWORD,
                                onClick = { authType = AuthType.PASSWORD },
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.Rounded.Lock,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                },
                                label = { Text("Password") },
                                modifier = Modifier.weight(1f),
                            )
                            FilterChip(
                                selected = authType == AuthType.KEY,
                                onClick = { authType = AuthType.KEY },
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.Rounded.Key,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                },
                                label = { Text("Private Key") },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }

                    if (authType == AuthType.PASSWORD) {
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text("SSH Password") },
                            placeholder = {
                                Text(
                                    if (isEditing && profile?.isVless() == false) {
                                        "Leave blank to keep saved password"
                                    } else {
                                        "Enter password"
                                    },
                                )
                            },
                            singleLine = true,
                            visualTransformation = if (showPassword) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            trailingIcon = {
                                IconButton(onClick = { showPassword = !showPassword }) {
                                    Icon(
                                        imageVector = if (showPassword) {
                                            Icons.Rounded.VisibilityOff
                                        } else {
                                            Icons.Rounded.Visibility
                                        },
                                        contentDescription = "Toggle password visibility",
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        OutlinedButton(
                            onClick = onRequestPickPemFile,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.UploadFile,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Import .pem / OpenSSH Key File")
                        }

                        OutlinedTextField(
                            value = privateKey,
                            onValueChange = { privateKey = it },
                            label = { Text("Private Key (PEM / OpenSSH)") },
                            placeholder = {
                                Text(
                                    if (isEditing && profile?.isVless() == false && profile.authType == AuthType.KEY) {
                                        "Leave blank to keep saved private key"
                                    } else {
                                        "-----BEGIN OPENSSH PRIVATE KEY-----"
                                    },
                                )
                            },
                            minLines = 3,
                            maxLines = 5,
                            textStyle = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )

                        OutlinedTextField(
                            value = keyPassphrase,
                            onValueChange = { keyPassphrase = it },
                            label = { Text("Key Passphrase (Optional)") },
                            placeholder = {
                                Text(
                                    if (isEditing && profile?.isVless() == false && profile.authType == AuthType.KEY) {
                                        "Leave blank to keep existing passphrase"
                                    } else {
                                        "Empty if key is unencrypted"
                                    },
                                )
                            },
                            singleLine = true,
                            visualTransformation = if (showPassphrase) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            trailingIcon = {
                                IconButton(onClick = { showPassphrase = !showPassphrase }) {
                                    Icon(
                                        imageVector = if (showPassphrase) {
                                            Icons.Rounded.VisibilityOff
                                        } else {
                                            Icons.Rounded.Visibility
                                        },
                                        contentDescription = "Toggle passphrase visibility",
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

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
                            Text(
                                text = "Bypass Iran & LAN",
                                style = MaterialTheme.typography.bodyMedium,
                                color = TunSshColors.TextPrimary,
                            )
                            Text(
                                text = "Keep domestic Iranian sites & local network direct",
                                style = MaterialTheme.typography.bodySmall,
                                color = TunSshColors.TextMuted,
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Switch(
                            checked = bypassIranLan,
                            onCheckedChange = { bypassIranLan = it },
                        )
                    }
                }

                if (!isVless && profile?.pinnedHostKey != null) {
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
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.VerifiedUser,
                                    contentDescription = null,
                                    tint = TunSshColors.ConnectedGreen,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Column {
                                    Text(
                                        text = "Pinned Host Key (${profile.pinnedHostKey.algorithm})",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TunSshColors.TextPrimary,
                                    )
                                    Text(
                                        text = profile.pinnedHostKey.sha256,
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        color = TunSshColors.TextMuted,
                                        maxLines = 1,
                                    )
                                }
                            }
                            TextButton(onClick = { onClearHostKey(profile.id) }) {
                                Text("Clear", color = TunSshColors.WarningAmber)
                            }
                        }
                    }
                }

                if (errorText != null) {
                    Text(
                        text = errorText!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = TunSshColors.ErrorRed,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val trimmedHost = host.trim()
                    val parsedPort = portText.toIntOrNull()
                    if (isVless) {
                        val uuidTrimmed = vlessUuid.trim()
                        val needsUuid = !isEditing || profile?.isVless() != true
                        when {
                            trimmedHost.isEmpty() -> errorText = "Server host is required."
                            parsedPort == null || parsedPort !in 1..65535 -> {
                                errorText = "Port must be between 1 and 65535."
                            }
                            needsUuid && uuidTrimmed.isEmpty() -> {
                                errorText = "VLESS UUID is required."
                            }
                            vlessSecurity == "reality" && vlessPublicKey.isBlank() -> {
                                errorText = "Reality public key (pbk) is required."
                            }
                            vlessSecurity == "reality" && vlessSni.isBlank() -> {
                                errorText = "SNI is required for Reality."
                            }
                            else -> {
                                val alpnList = vlessAlpnCsv
                                    .split(",")
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                val cfg = VlessConfigDTO(
                                    flow = if (vlessNetwork == "tcp") vlessFlow.trim() else "",
                                    encryption = vlessEncryption.trim().ifBlank { "none" },
                                    network = vlessNetwork,
                                    security = vlessSecurity,
                                    sni = vlessSni.trim(),
                                    fingerprint = vlessFingerprint.trim(),
                                    publicKey = vlessPublicKey.trim(),
                                    shortId = vlessShortId.trim(),
                                    spiderX = vlessSpiderX.trim(),
                                    alpn = alpnList,
                                    host = vlessHost.trim(),
                                    path = vlessPath.trim(),
                                    serviceName = vlessServiceName.trim(),
                                    mode = vlessMode.trim(),
                                    allowInsecure = vlessAllowInsecure,
                                    enableUdp = vlessEnableUdp,
                                )
                                onSave(
                                    profile?.id,
                                    name.trim().ifBlank { "$trimmedHost:$parsedPort" },
                                    trimmedHost,
                                    parsedPort,
                                    "",
                                    AuthType.PASSWORD,
                                    "",
                                    "",
                                    "",
                                    bypassIranLan,
                                    TunnelProtocol.VLESS,
                                    uuidTrimmed,
                                    cfg,
                                )
                            }
                        }
                    } else {
                        val trimmedUser = username.trim()
                        when {
                            trimmedHost.isEmpty() -> errorText = "Server host is required."
                            parsedPort == null || parsedPort !in 1..65535 -> {
                                errorText = "Port must be between 1 and 65535."
                            }
                            trimmedUser.isEmpty() -> errorText = "Username is required."
                            authType == AuthType.KEY &&
                                privateKey.isBlank() &&
                                (!isEditing || profile?.isVless() == true || profile?.authType != AuthType.KEY) -> {
                                errorText = "Paste or import a PEM/OpenSSH private key."
                            }
                            else -> {
                                onSave(
                                    profile?.id,
                                    name.trim().ifBlank { "$trimmedHost:$parsedPort" },
                                    trimmedHost,
                                    parsedPort,
                                    trimmedUser,
                                    authType,
                                    password,
                                    privateKey,
                                    keyPassphrase,
                                    bypassIranLan,
                                    TunnelProtocol.SSH,
                                    "",
                                    null,
                                )
                            }
                        }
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
