package `is`.su.chute

import android.content.ContextWrapper
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.DriveFileMove
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.json.JSONObject
import java.util.Locale

@Composable
fun ApprovalsBanner(
    approvals: List<VaultApproval>,
    vaultUnlocked: Boolean,
    onUnlockNeeded: () -> Unit,
    onApprove: (VaultApproval) -> Unit,
    onDeny: (VaultApproval) -> Unit,
) {
    if (approvals.isEmpty()) return
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        for (a in approvals) {
            Surface(
                color = Ink.lift,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, Ink.accent),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Agent Request: ${a.itemLabel}",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp,
                            color = Ink.ink,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = a.mode.uppercase(Locale.US),
                            fontFamily = Faces.mono,
                            fontSize = 10.sp,
                            color = Ink.accent,
                        )
                    }
                    Text(
                        text = "${a.requesterAgent} (${a.requesterDevice}) · \"${a.reason}\"",
                        fontSize = 12.sp,
                        color = Ink.mid,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { if (vaultUnlocked) onApprove(a) else onUnlockNeeded() },
                            shape = RoundedCornerShape(20.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = Ink.ink,
                                contentColor = Ink.paper,
                            ),
                        ) {
                            Text(
                                text = if (vaultUnlocked) "Approve (60s)" else "Unlock to Approve",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                        TextButton(onClick = { onDeny(a) }) {
                            Text("Deny", fontSize = 12.sp, color = Ink.accent)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DriveTabContent(
    activeSpace: String,
    prefix: String,
    nodes: List<DriveNode>,
    sharedSpaces: List<SharedSpace>,
    busy: Boolean,
    nowMs: Long,
    onSelectSpace: (String) -> Unit,
    onOpenFolder: (String) -> Unit,
    onNavigateUp: () -> Unit,
    onRefresh: () -> Unit,
    onOpenNode: (DriveNode) -> Unit,
    onShareLink: (DriveNode) -> Unit,
    onMoveNode: (DriveNode, String) -> Unit,
    onDeleteNode: (DriveNode) -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize()) {
        // Space chips (My Sync / My Crate / Shared Spaces)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            PillChip(
                label = "Sync",
                selected = activeSpace == "sync",
                onClick = { onSelectSpace("sync") },
            )
            PillChip(
                label = "Crate",
                selected = activeSpace == "vault",
                onClick = { onSelectSpace("vault") },
            )
            for (sp in sharedSpaces) {
                PillChip(
                    label = "${sp.name} (${sp.mySyncMode})",
                    selected = activeSpace == sp.id,
                    onClick = { onSelectSpace(sp.id) },
                )
            }
        }

        // Subtitle / breadcrumb bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (prefix.isNotEmpty()) {
                IconButton(
                    onClick = onNavigateUp,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Up", tint = Ink.ink, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(6.dp))
                Text(
                    text = "/$prefix",
                    fontFamily = Faces.mono,
                    fontSize = 12.sp,
                    color = Ink.mid,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                Text(
                    text = when (activeSpace) {
                        "sync" -> "Auto-synced across desktops · offline-first"
                        "vault" -> "On-demand cloud Crate · never auto-downloaded"
                        else -> "Shared folder"
                    },
                    fontSize = 12.sp,
                    color = Ink.soft,
                )
            }
        }
        HorizontalDivider(thickness = 1.dp, color = Ink.hair)

        PullToRefreshBox(
            isRefreshing = busy,
            onRefresh = onRefresh,
            modifier = Modifier.fillMaxSize(),
        ) {
            if (nodes.isEmpty() && !busy) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(32.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = if (activeSpace == "sync") "Sync is empty" else "Crate is empty",
                            fontFamily = Faces.serif,
                            fontSize = 18.sp,
                            color = Ink.ink,
                        )
                        Text(
                            text = "Tap + above to upload a file directly here.",
                            fontSize = 13.sp,
                            color = Ink.soft,
                        )
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = 24.dp),
                ) {
                    items(nodes, key = { "${it.space}:${it.path}" }) { node ->
                        DriveNodeRow(
                            node = node,
                            activeSpace = activeSpace,
                            nowMs = nowMs,
                            onClick = {
                                if (node.kind == "dir") onOpenFolder(node.path)
                                else onOpenNode(node)
                            },
                            onShareLink = { onShareLink(node) },
                            onMoveOpposite = {
                                val target = if (activeSpace == "sync") "vault" else "sync"
                                onMoveNode(node, target)
                            },
                            onDelete = { onDeleteNode(node) },
                        )
                        HorizontalDivider(thickness = 1.dp, color = Ink.hair)
                    }
                }
            }
        }
    }
}

@Composable
private fun DriveNodeRow(
    node: DriveNode,
    activeSpace: String,
    nowMs: Long,
    onClick: () -> Unit,
    onShareLink: () -> Unit,
    onMoveOpposite: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuExpanded by remember { mutableStateOf(false) }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = if (node.kind == "dir") Icons.Rounded.Folder else Icons.Rounded.Description,
            contentDescription = null,
            tint = if (node.kind == "dir") Ink.accent else Ink.mid,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = ChuteLogic.middleEllipsize(node.name, 38),
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                color = Ink.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            val meta = if (node.kind == "dir") {
                "Folder · ${ChuteLogic.formatRelativeTime(node.updatedAtMs, nowMs)}"
            } else {
                "${ChuteLogic.formatBytes(node.size)} · ${node.updatedBy} · ${ChuteLogic.formatRelativeTime(node.updatedAtMs, nowMs)}"
            }
            Text(text = meta, fontSize = 12.sp, color = Ink.soft, maxLines = 1)
        }
        Box {
            IconButton(onClick = { menuExpanded = true }) {
                Icon(Icons.Rounded.MoreVert, "Actions", tint = Ink.mid)
            }
            DropdownMenu(
                expanded = menuExpanded,
                onDismissRequest = { menuExpanded = false },
                containerColor = Ink.lift,
            ) {
                if (node.kind == "file") {
                    DropdownMenuItem(
                        text = { Text("Copy 7-day Share Link", color = Ink.ink) },
                        leadingIcon = { Icon(Icons.Rounded.Link, null, tint = Ink.mid) },
                        onClick = {
                            menuExpanded = false
                            onShareLink()
                        },
                    )
                }
                if (activeSpace == "sync" || activeSpace == "vault") {
                    DropdownMenuItem(
                        text = {
                            Text(
                                if (activeSpace == "sync") "Move to Crate" else "Move to Sync",
                                color = Ink.ink,
                            )
                        },
                        leadingIcon = { Icon(Icons.AutoMirrored.Rounded.DriveFileMove, null, tint = Ink.mid) },
                        onClick = {
                            menuExpanded = false
                            onMoveOpposite()
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text("Delete", color = Ink.accent) },
                    leadingIcon = { Icon(Icons.Rounded.DeleteOutline, null, tint = Ink.accent) },
                    onClick = {
                        menuExpanded = false
                        onDelete()
                    },
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultTabContent(
    vaultState: VaultSessionState,
    onUnlock: (String) -> Unit,
    onUnlockWithMasterKey: (ByteArray) -> Unit,
    onCreateVault: (String) -> Unit,
    onLock: () -> Unit,
    onRefresh: () -> Unit,
    onCopySecret: (String, String) -> Unit,
    onSaveItem: (vaultId: String?, existingId: String?, kind: String, payload: JSONObject, agentPolicy: String) -> Unit,
    onDeleteItem: (DecryptedVaultItem) -> Unit,
) {
    val context = LocalContext.current
    val activity = remember(context) {
        var c = context
        while (c is ContextWrapper && c !is FragmentActivity) c = c.baseContext
        c as? FragmentActivity
    }
    val autofillMgr = remember { context.getSystemService(AutofillManager::class.java) }
    var autofillEnabled by remember {
        mutableStateOf(runCatching { autofillMgr?.hasEnabledAutofillServices() == true }.getOrDefault(false))
    }
    val bioAvailable = remember { BiometricVaultLock.canUseBiometrics(context) }
    var bioEnrolled by remember { mutableStateOf(BiometricVaultLock.isEnrolled(context)) }
    var bioStatusMsg by remember { mutableStateOf<String?>(null) }

    // Re-check autofill status periodically while on Vault tab (updates after returning from Android Settings).
    LaunchedEffect(Unit) {
        while (true) {
            autofillEnabled = runCatching { autofillMgr?.hasEnabledAutofillServices() == true }.getOrDefault(false)
            delay(2000L)
        }
    }

    // Printable Recovery Key dialog after initial Vault creation
    val recoveryKey = vaultState.lastRecoveryKey
    if (recoveryKey != null) {
        AlertDialog(
            onDismissRequest = { VaultSession.clearRecoveryKey() },
            containerColor = Ink.lift,
            titleContentColor = Ink.ink,
            textContentColor = Ink.mid,
            title = { Text("Save Your Recovery Key", fontFamily = Faces.serif) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Chute is zero-knowledge. Save this key offline — if you forget your master password, nothing else can recover your Vault.")
                    Surface(
                        color = Ink.paper,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, Ink.hair),
                    ) {
                        Text(
                            text = recoveryKey,
                            fontFamily = Faces.mono,
                            fontSize = 12.sp,
                            color = Ink.ink,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    onCopySecret(recoveryKey, "Recovery Key")
                    VaultSession.clearRecoveryKey()
                }) {
                    Text("Copy & Done", color = Ink.accent, fontWeight = FontWeight.SemiBold)
                }
            },
        )
    }

    if (!vaultState.unlocked) {
        VaultLockedView(
            vaultState = vaultState,
            autofillEnabled = autofillEnabled,
            bioEnrolled = bioEnrolled && activity != null,
            onBiometricUnlock = {
                val act = activity ?: return@VaultLockedView
                BiometricVaultLock.authenticateAndUnwrap(
                    activity = act,
                    subtitle = "Unlock Chute Vault",
                    onUnlocked = { mk -> onUnlockWithMasterKey(mk) },
                    onFallbackToPassword = { bioEnrolled = BiometricVaultLock.isEnrolled(context) },
                    onError = { bioEnrolled = BiometricVaultLock.isEnrolled(context) },
                )
            },
            onEnableAutofill = {
                runCatching {
                    val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                        data = Uri.parse("package:${context.packageName}")
                    }
                    context.startActivity(intent)
                }
            },
            onUnlock = onUnlock,
            onCreateVault = onCreateVault,
        )
        return
    }

    var search by remember { mutableStateOf("") }
    var kindFilter by remember { mutableStateOf("all") }
    var editingItem by remember { mutableStateOf<DecryptedVaultItem?>(null) }
    var showEditor by remember { mutableStateOf(false) }

    // 1-second ticker for live TOTP countdowns
    var nowSecs by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000L)
            nowSecs = System.currentTimeMillis() / 1000L
        }
    }

    val filtered = remember(vaultState.items, search, kindFilter) {
        val q = search.trim().lowercase(Locale.US)
        vaultState.items.filter { item ->
            val kindOk = kindFilter == "all" || item.kind == kindFilter
            val queryOk = q.isEmpty() || item.data.toString().lowercase(Locale.US).contains(q)
            kindOk && queryOk
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        if (!autofillEnabled) {
            Surface(
                color = Ink.lift,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, Ink.hair),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 8.dp),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Autofill & Passkeys", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = Ink.ink)
                        Text("Fill passwords, 2FA, cards & passkeys across Android apps & Brave.", fontSize = 11.sp, color = Ink.soft)
                    }
                    TextButton(onClick = {
                        runCatching {
                            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                data = Uri.parse("package:${context.packageName}")
                            }
                            context.startActivity(intent)
                        }
                    }) {
                        Text("Enable", color = Ink.accent, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        if (bioAvailable && activity != null) {
            Surface(
                color = Ink.lift,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, Ink.hair),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 4.dp),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (bioEnrolled) "Biometric Unlock Active" else "Biometric Quick-Unlock",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                            color = Ink.ink,
                        )
                        Text(
                            text = bioStatusMsg ?: if (bioEnrolled) {
                                "Hardware-backed Keystore unlock for Vault, Autofill & Passkeys."
                            } else {
                                "1-tap fingerprint/face unlock for Vault, Autofill & Passkeys."
                            },
                            fontSize = 11.sp,
                            color = Ink.soft,
                        )
                    }
                    TextButton(onClick = {
                        bioStatusMsg = null
                        if (bioEnrolled) {
                            BiometricVaultLock.clear(context)
                            bioEnrolled = false
                            bioStatusMsg = "Biometric unlock disabled."
                        } else {
                            val mk = VaultSession.exportMasterKeyCopy()
                            if (mk != null) {
                                BiometricVaultLock.enroll(
                                    activity = activity,
                                    masterKeyCopy = mk,
                                    onSuccess = {
                                        bioEnrolled = true
                                        bioStatusMsg = null
                                    },
                                    onError = { msg -> bioStatusMsg = msg },
                                )
                            }
                        }
                    }) {
                        Text(
                            text = if (bioEnrolled) "Disable" else "Enable",
                            color = if (bioEnrolled) Ink.mid else Ink.accent,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                        )
                    }
                }
            }
        }

        // Search + Lock + New row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("Search Vault…", color = Ink.soft, fontSize = 13.sp) },
                shape = RoundedCornerShape(12.dp),
                colors = vaultFieldColors(),
            )
            IconButton(onClick = {
                editingItem = null
                showEditor = true
            }) {
                Icon(Icons.Rounded.Add, "New Item", tint = Ink.ink)
            }
            IconButton(onClick = onLock) {
                Icon(Icons.Rounded.Lock, "Lock Vault", tint = Ink.mid)
            }
        }

        // Kind filter pills
        val kinds = listOf(
            "all" to "All",
            "login" to "Logins",
            "card" to "Cards",
            "api_key" to "API Keys",
            "passkey" to "Passkeys",
            "ssh_key" to "SSH",
            "note" to "Notes",
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for ((k, label) in kinds) {
                PillChip(label = label, selected = kindFilter == k, onClick = { kindFilter = k })
            }
        }
        HorizontalDivider(thickness = 1.dp, color = Ink.hair, modifier = Modifier.padding(top = 4.dp))

        PullToRefreshBox(
            isRefreshing = vaultState.busy,
            onRefresh = onRefresh,
            modifier = Modifier.fillMaxSize(),
        ) {
            if (filtered.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(32.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("No vault items", fontFamily = Faces.serif, fontSize = 18.sp, color = Ink.ink)
                        Text("Tap + to store a login, card, API key, or note.", fontSize = 13.sp, color = Ink.soft)
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(filtered, key = { "${it.vaultId}:${it.id}" }) { item ->
                        VaultItemCard(
                            item = item,
                            nowSecs = nowSecs,
                            onCopy = onCopySecret,
                            onEdit = {
                                editingItem = item
                                showEditor = true
                            },
                            onDelete = { onDeleteItem(item) },
                        )
                    }
                }
            }
        }
    }

    if (showEditor) {
        VaultItemEditorSheet(
            existing = editingItem,
            defaultKind = if (kindFilter != "all") kindFilter else "login",
            onDismiss = { showEditor = false },
            onSave = { kind, payload, policy ->
                onSaveItem(editingItem?.vaultId, editingItem?.id, kind, payload, policy)
                showEditor = false
            },
        )
    }
}

@Composable
private fun VaultLockedView(
    vaultState: VaultSessionState,
    autofillEnabled: Boolean,
    bioEnrolled: Boolean,
    onBiometricUnlock: () -> Unit,
    onEnableAutofill: () -> Unit,
    onUnlock: (String) -> Unit,
    onCreateVault: (String) -> Unit,
) {
    var pw by remember { mutableStateOf("") }
    var confirmPw by remember { mutableStateOf("") }
    var localErr by remember { mutableStateOf<String?>(null) }
    val isCreating = vaultState.profileLoaded && !vaultState.hasProfile

    LaunchedEffect(bioEnrolled, isCreating) {
        if (bioEnrolled && !isCreating) {
            onBiometricUnlock()
        }
    }

    fun submit() {
        localErr = null
        if (isCreating) {
            if (pw.length < 10) {
                localErr = "Use at least 10 characters."
                return
            }
            if (pw != confirmPw) {
                localErr = "Passwords do not match."
                return
            }
            onCreateVault(pw)
        } else {
            if (pw.isBlank()) return
            onUnlock(pw)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            color = Ink.lift,
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, Ink.hair),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.Security, null, tint = Ink.ink, modifier = Modifier.size(22.dp))
                    Text(
                        text = if (isCreating) "Create Zero-Knowledge Vault" else "Unlock Chute Vault",
                        fontFamily = Faces.serif,
                        fontSize = 21.sp,
                        color = Ink.ink,
                    )
                }
                Text(
                    text = "Encrypted on-device with PBKDF2-SHA256 (600k) + AES-256-GCM. Keys never leave device RAM.",
                    fontSize = 12.sp,
                    color = Ink.soft,
                )
                if (bioEnrolled && !isCreating) {
                    OutlinedButton(
                        onClick = onBiometricUnlock,
                        enabled = !vaultState.busy,
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                        shape = RoundedCornerShape(22.dp),
                        border = BorderStroke(1.dp, Ink.frame),
                    ) {
                        Text("Unlock with Biometrics", color = Ink.ink, fontWeight = FontWeight.Medium)
                    }
                }
                OutlinedTextField(
                    value = pw,
                    onValueChange = {
                        pw = it
                        localErr = null
                        VaultSession.clearError()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !vaultState.busy,
                    placeholder = { Text("Master password", color = Ink.soft) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(imeAction = if (isCreating) ImeAction.Next else ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                    shape = RoundedCornerShape(12.dp),
                    colors = vaultFieldColors(),
                )
                if (isCreating) {
                    OutlinedTextField(
                        value = confirmPw,
                        onValueChange = {
                            confirmPw = it
                            localErr = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        enabled = !vaultState.busy,
                        placeholder = { Text("Confirm master password", color = Ink.soft) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submit() }),
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                }
                val err = localErr ?: vaultState.error
                if (err != null) {
                    Text(text = err, color = Ink.accent, fontSize = 13.sp)
                }
                Button(
                    onClick = { submit() },
                    enabled = !vaultState.busy && pw.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp),
                    shape = RoundedCornerShape(23.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Ink.ink, contentColor = Ink.paper),
                ) {
                    if (vaultState.busy) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = Ink.paper, strokeWidth = 2.dp)
                    } else {
                        Text(if (isCreating) "Create Vault" else "Unlock", fontWeight = FontWeight.Medium)
                    }
                }
                if (!autofillEnabled) {
                    OutlinedButton(
                        onClick = onEnableAutofill,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(23.dp),
                        border = BorderStroke(1.dp, Ink.frame),
                    ) {
                        Text("Enable Android System Autofill", color = Ink.ink, fontSize = 13.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultItemCard(
    item: DecryptedVaultItem,
    nowSecs: Long,
    onCopy: (String, String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val icon = when (item.kind) {
        "login" -> Icons.Rounded.Password
        "card" -> Icons.Rounded.CreditCard
        "api_key" -> Icons.Rounded.Key
        "passkey" -> Icons.Rounded.VpnKey
        "ssh_key" -> Icons.Rounded.Terminal
        else -> Icons.Rounded.Description
    }

    Surface(
        color = Ink.lift,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, Ink.hair),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onEdit),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(icon, null, tint = Ink.mid, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.title,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 15.sp,
                        color = Ink.ink,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val subtitle = when (item.kind) {
                        "login" -> listOf(item.username, item.url).filter { it.isNotBlank() }.joinToString(" · ")
                        "card" -> "${item.cardBrand.uppercase(Locale.US)} · •••• ${item.last4} · ${item.expMonth}/${item.expYear}" +
                            if (item.cardholder.isNotBlank()) " · ${item.cardholder}" else ""
                        "api_key" -> listOf(item.provider, item.endpoint).filter { it.isNotBlank() }.joinToString(" · ")
                        "passkey" -> listOf(item.rpId, item.userName).filter { it.isNotBlank() }.joinToString(" · ")
                        "ssh_key" -> item.publicKey.take(40)
                        else -> item.notes.take(80)
                    }
                    if (subtitle.isNotBlank()) {
                        Text(
                            text = subtitle,
                            fontSize = 12.sp,
                            color = Ink.soft,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (item.envelope.agentPolicy != "never") {
                    Text(
                        text = "AI:${item.envelope.agentPolicy}",
                        fontFamily = Faces.mono,
                        fontSize = 10.sp,
                        color = Ink.accent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(Ink.block)
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }

            // 1-tap action strip
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                when (item.kind) {
                    "login" -> {
                        if (item.username.isNotBlank()) MiniAction("User") { onCopy(item.username, "Username") }
                        if (item.password.isNotBlank()) MiniAction("Pass") { onCopy(item.password, "Password") }
                        if (item.totp.isNotBlank()) {
                            val totp = VaultCrypto.computeTotp(item.totp, nowSecs)
                            if (totp != null) {
                                MiniAction("${totp.formatted} (${totp.remainingSec}s)", highlight = true) {
                                    onCopy(totp.raw, "2FA code")
                                }
                            }
                        }
                    }
                    "card" -> {
                        if (item.cardNumber.isNotBlank()) {
                            MiniAction("Copy #") { onCopy(item.cardNumber.filter { it.isDigit() }, "Card number") }
                        }
                        if (item.cvv.isNotBlank()) MiniAction("CVV") { onCopy(item.cvv, "CVV") }
                        if (item.expMonth.isNotBlank() && item.expYear.isNotBlank()) {
                            MiniAction("Exp") { onCopy("${item.expMonth}/${item.expYear}", "Expiry") }
                        }
                    }
                    "api_key" -> {
                        if (item.secret.isNotBlank()) MiniAction("Secret") { onCopy(item.secret, "API secret") }
                        MiniAction("Ref") { onCopy("chute://${item.vaultName}/${item.title}", "Secret ref") }
                    }
                    "passkey" -> {
                        if (item.credentialId.isNotBlank()) MiniAction("Cred ID") { onCopy(item.credentialId, "Credential ID") }
                    }
                    "ssh_key" -> {
                        if (item.publicKey.isNotBlank()) MiniAction("Pub") { onCopy(item.publicKey, "Public key") }
                        if (item.privateKey.isNotBlank()) MiniAction("Priv") { onCopy(item.privateKey, "Private key") }
                    }
                    else -> {
                        if (item.notes.isNotBlank()) MiniAction("Copy") { onCopy(item.notes, "Note") }
                    }
                }
                MiniAction("Delete", danger = true, onClick = onDelete)
            }
        }
    }
}

@Composable
private fun MiniAction(
    label: String,
    highlight: Boolean = false,
    danger: Boolean = false,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        color = if (highlight) Ink.ink else Ink.paper,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, if (danger) Ink.accent.copy(alpha = 0.45f) else Ink.hair),
    ) {
        Text(
            text = label,
            fontFamily = if (highlight) Faces.mono else Faces.sans,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            color = when {
                highlight -> Ink.paper
                danger -> Ink.accent
                else -> Ink.ink
            },
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
        )
    }
}

@Composable
private fun PillChip(label: String, selected: Boolean, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        color = if (selected) Ink.accentSoft else Ink.lift,
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, if (selected) Ink.accent else Ink.hair),
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) Ink.accent else Ink.mid,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VaultItemEditorSheet(
    existing: DecryptedVaultItem?,
    defaultKind: String,
    onDismiss: () -> Unit,
    onSave: (kind: String, payload: JSONObject, agentPolicy: String) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var kind by remember { mutableStateOf(existing?.kind ?: defaultKind) }
    var title by remember { mutableStateOf(existing?.data?.optString("title", "") ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var url by remember { mutableStateOf(existing?.url ?: "") }
    var totp by remember { mutableStateOf(existing?.totp ?: "") }
    var cardholder by remember { mutableStateOf(existing?.cardholder ?: "") }
    var cardNumber by remember { mutableStateOf(existing?.cardNumber ?: "") }
    var expMonth by remember { mutableStateOf(existing?.expMonth ?: "") }
    var expYear by remember { mutableStateOf(existing?.expYear ?: "") }
    var cvv by remember { mutableStateOf(existing?.cvv ?: "") }
    var provider by remember { mutableStateOf(existing?.provider ?: "") }
    var endpoint by remember { mutableStateOf(existing?.endpoint ?: "") }
    var secret by remember { mutableStateOf(existing?.secret ?: "") }
    var rpId by remember { mutableStateOf(existing?.rpId ?: "") }
    var userName by remember { mutableStateOf(existing?.userName ?: "") }
    var credentialId by remember { mutableStateOf(existing?.credentialId ?: "") }
    var publicKey by remember { mutableStateOf(existing?.publicKey ?: "") }
    var privateKey by remember { mutableStateOf(existing?.privateKey ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    var agentPolicy by remember { mutableStateOf(existing?.envelope?.agentPolicy ?: "never") }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = Ink.lift,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = if (existing == null) "New Vault Item" else "Edit Vault Item",
                fontFamily = Faces.serif,
                fontSize = 22.sp,
                color = Ink.ink,
            )

            if (existing == null) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    for ((k, lbl) in listOf(
                        "login" to "Login",
                        "card" to "Card",
                        "api_key" to "API Key",
                        "passkey" to "Passkey",
                        "ssh_key" to "SSH",
                        "note" to "Note",
                    )) {
                        PillChip(label = lbl, selected = kind == k, onClick = { kind = k })
                    }
                }
            }

            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                label = { Text("Title") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                colors = vaultFieldColors(),
            )

            when (kind) {
                "login" -> {
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text("Username / Email") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text("Password") },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            colors = vaultFieldColors(),
                        )
                        TextButton(onClick = { password = VaultCrypto.generatePassword(24) }) {
                            Text("Gen", color = Ink.accent)
                        }
                    }
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("Website URL") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = totp,
                        onValueChange = { totp = it },
                        label = { Text("2FA TOTP Secret or otpauth://") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                }
                "card" -> {
                    OutlinedTextField(
                        value = cardholder,
                        onValueChange = { cardholder = it },
                        label = { Text("Cardholder Name") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = cardNumber,
                        onValueChange = { cardNumber = it },
                        label = { Text("Card Number") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    val digits = cardNumber.filter { it.isDigit() }
                    if (digits.length >= 12) {
                        val brand = VaultCrypto.detectCardBrand(cardNumber).uppercase(Locale.US)
                        val valid = VaultCrypto.validateLuhn(cardNumber)
                        Text(
                            text = "$brand · ${if (valid) "Valid Luhn" else "Check card digits"}",
                            fontSize = 12.sp,
                            color = if (valid) Ink.active else Ink.accent,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = expMonth,
                            onValueChange = { expMonth = it },
                            label = { Text("MM") },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            colors = vaultFieldColors(),
                        )
                        OutlinedTextField(
                            value = expYear,
                            onValueChange = { expYear = it },
                            label = { Text("YYYY") },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            colors = vaultFieldColors(),
                        )
                        OutlinedTextField(
                            value = cvv,
                            onValueChange = { cvv = it },
                            label = { Text("CVV") },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            colors = vaultFieldColors(),
                        )
                    }
                }
                "api_key" -> {
                    OutlinedTextField(
                        value = provider,
                        onValueChange = { provider = it },
                        label = { Text("Provider (e.g. Stripe, OpenAI)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = secret,
                        onValueChange = { secret = it },
                        label = { Text("API Secret / Token") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = endpoint,
                        onValueChange = { endpoint = it },
                        label = { Text("Base URL / Endpoint (optional)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                }
                "passkey" -> {
                    OutlinedTextField(
                        value = rpId,
                        onValueChange = { rpId = it },
                        label = { Text("Relying Party (e.g. github.com)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = userName,
                        onValueChange = { userName = it },
                        label = { Text("Account / User") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = credentialId,
                        onValueChange = { credentialId = it },
                        label = { Text("Credential ID") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                }
                "ssh_key" -> {
                    OutlinedTextField(
                        value = publicKey,
                        onValueChange = { publicKey = it },
                        label = { Text("Public Key") },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                    OutlinedTextField(
                        value = privateKey,
                        onValueChange = { privateKey = it },
                        label = { Text("Private Key") },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 3,
                        shape = RoundedCornerShape(12.dp),
                        colors = vaultFieldColors(),
                    )
                }
            }

            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it },
                label = { Text("Notes") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                shape = RoundedCornerShape(12.dp),
                colors = vaultFieldColors(),
            )

            Text("AI AGENT POLICY", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp, color = Ink.soft)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                PillChip("Never (Blind)", agentPolicy == "never") { agentPolicy = "never" }
                PillChip("Approve", agentPolicy == "approve") { agentPolicy = "approve" }
                PillChip("Inject Only", agentPolicy == "inject_only") { agentPolicy = "inject_only" }
            }

            Button(
                onClick = {
                    val obj = JSONObject().put("title", title.trim())
                    when (kind) {
                        "login" -> {
                            obj.put("username", username.trim())
                            obj.put("password", password)
                            obj.put("url", url.trim())
                            obj.put("totp", totp.trim())
                        }
                        "card" -> {
                            obj.put("cardholder", cardholder.trim())
                            obj.put("number", cardNumber.trim())
                            obj.put("brand", VaultCrypto.detectCardBrand(cardNumber))
                            obj.put("exp_month", expMonth.trim())
                            obj.put("exp_year", expYear.trim())
                            obj.put("cvv", cvv.trim())
                        }
                        "api_key" -> {
                            obj.put("provider", provider.trim())
                            obj.put("endpoint", endpoint.trim())
                            obj.put("secret", secret)
                        }
                        "passkey" -> {
                            obj.put("rp_id", rpId.trim())
                            obj.put("user_name", userName.trim())
                            obj.put("credential_id", credentialId.trim())
                        }
                        "ssh_key" -> {
                            obj.put("public_key", publicKey.trim())
                            obj.put("private_key", privateKey.trim())
                        }
                    }
                    obj.put("notes", notes)
                    onSave(kind, obj, agentPolicy)
                },
                enabled = title.isNotBlank(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp),
                shape = RoundedCornerShape(23.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Ink.ink, contentColor = Ink.paper),
            ) {
                Text("Save Encrypted", fontWeight = FontWeight.Medium)
            }
        }
    }
}

@Composable
private fun vaultFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = Ink.ink,
    unfocusedTextColor = Ink.ink,
    focusedContainerColor = Ink.paper,
    unfocusedContainerColor = Ink.paper,
    focusedBorderColor = Ink.accent,
    unfocusedBorderColor = Ink.frame,
    cursorColor = Ink.accent,
)
