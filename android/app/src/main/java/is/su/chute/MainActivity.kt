package `is`.su.chute

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Notes
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WaterDrop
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
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import coil3.compose.AsyncImage
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {
    private val viewModel: ChuteViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIntent(intent)

        setContent {
            ChuteTheme {
                ChuteApp(viewModel = viewModel)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.onForegroundStart()
    }

    override fun onStop() {
        super.onStop()
        viewModel.onForegroundStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (data.startsWith("chute://setup", ignoreCase = true)) {
            viewModel.handleDeepLink(data)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ChuteApp(viewModel: ChuteViewModel) {
    val config by viewModel.configFlow.collectAsState()
    val items by viewModel.itemsFlow.collectAsState()
    val outbox by viewModel.outboxFlow.collectAsState()
    val vaultState by viewModel.vaultFlow.collectAsState()
    val ui by viewModel.ui.collectAsState()

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    var showSettings by remember { mutableStateOf(false) }

    val pendingReplace = ui.pendingReplaceSetup
    if (pendingReplace != null && config != null) {
        val currentHost = ChuteLogic.extractHost(config!!.serverUrl)
        val newHost = ChuteLogic.extractHost(pendingReplace.serverUrl)
        AlertDialog(
            onDismissRequest = { viewModel.dismissReplaceDialog() },
            containerColor = Ink.lift,
            titleContentColor = Ink.ink,
            textContentColor = Ink.mid,
            title = { Text("Replace connection to $currentHost?", fontFamily = Faces.serif) },
            text = { Text("Fill setup fields for $newHost? You can review before connecting.") },
            confirmButton = {
                TextButton(onClick = { viewModel.confirmReplaceWithPendingLink() }) {
                    Text("Replace", color = Ink.accent, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissReplaceDialog() }) {
                    Text("Cancel", color = Ink.mid)
                }
            },
        )
    }

    if (config == null) {
        SetupScreen(
            url = ui.setupUrl,
            token = ui.setupToken,
            busy = ui.setupBusy,
            error = ui.setupError,
            onUrlChange = viewModel::updateSetupUrl,
            onTokenChange = viewModel::updateSetupToken,
            onPasteToken = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val text = cm.primaryClip?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)?.coerceToText(context)?.toString()
                if (!text.isNullOrBlank()) {
                    viewModel.handleSetupPaste(text)
                }
            },
            onConnect = viewModel::connect,
        )
    } else {
        val activeConfig = config!!
        ConnectedScreen(
            config = activeConfig,
            items = items.filter { it.id !in ui.hiddenItemIds },
            outbox = outbox,
            vaultState = vaultState,
            ui = ui,
            snackbarHostState = snackbarHostState,
            onSelectTab = viewModel::selectTab,
            onRefresh = viewModel::refreshItems,
            onRetryConnection = viewModel::retryConnection,
            onOpenSettings = {
                viewModel.clearSettingsError()
                showSettings = true
            },
            onPasteClipboard = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val clip = cm.primaryClip
                if (clip == null || clip.itemCount == 0) {
                    scope.launch { snackbarHostState.showSnackbar("Clipboard is empty") }
                } else if (ChuteActions.isClipSensitive(clip.description)) {
                    scope.launch { snackbarHostState.showSnackbar("Skipped: marked sensitive") }
                } else {
                    val clipItem = clip.getItemAt(0)
                    val uri = clipItem.uri
                    if (uri != null) {
                        viewModel.uploadUris(listOf(uri))
                    } else {
                        val txt = clipItem.coerceToText(context)?.toString()
                        if (txt.isNullOrEmpty()) {
                            scope.launch { snackbarHostState.showSnackbar("Clipboard is empty") }
                        } else {
                            ChuteActions.enqueueTextUpload(context, txt)
                        }
                    }
                }
            },
            onUploadUris = viewModel::uploadUris,
            onUploadUrisToDrive = { uris ->
                viewModel.uploadUrisToDrive(uris) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onSelectDriveSpace = viewModel::selectDriveSpace,
            onOpenDriveFolder = viewModel::openDriveFolder,
            onNavigateDriveUp = viewModel::navigateDriveUp,
            onRefreshDrive = viewModel::refreshDrive,
            onOpenDriveNode = { node ->
                viewModel.openDriveNode(
                    node = node,
                    launch = { intent -> context.startActivity(intent) },
                    onFeedback = { msg ->
                        scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                    },
                )
            },
            onShareDriveLink = { node ->
                viewModel.shareDriveNodeLink(node) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onMoveDriveNode = { node, toSpace ->
                viewModel.moveDriveNode(node, toSpace) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onDeleteDriveNode = { node ->
                viewModel.deleteDriveNode(node) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onUnlockVault = viewModel::unlockVault,
            onUnlockVaultWithMasterKey = viewModel::unlockVaultWithMasterKey,
            onCreateVault = viewModel::createVault,
            onLockVault = viewModel::lockVault,
            onRefreshVault = viewModel::refreshVault,
            onCopySensitive = { value, label ->
                viewModel.copySensitiveValue(value, label) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onSaveVaultItem = { vaultId, existingId, kind, payload, policy ->
                viewModel.saveVaultItem(vaultId, existingId, kind, payload, policy) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onDeleteVaultItem = { item ->
                viewModel.deleteVaultItem(item) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onResolveApproval = { apr, approve ->
                viewModel.resolveApproval(apr, approve) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onRetryOutbox = viewModel::retryOutbox,
            onDismissOutbox = viewModel::dismissOutbox,
            onCopyItem = { item ->
                viewModel.copyItem(item) { msg ->
                    scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                }
            },
            onShareItem = { item ->
                viewModel.shareItem(
                    item = item,
                    launch = { intent -> context.startActivity(intent) },
                    onFeedback = { msg ->
                        scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                    },
                )
            },
            onOpenItem = { item ->
                viewModel.openItem(
                    item = item,
                    launch = { intent -> context.startActivity(intent) },
                    onFeedback = { msg ->
                        scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
                    },
                )
            },
            onDeleteItem = { item ->
                viewModel.scheduleDeleteItem(item)
                scope.launch {
                    snackbarHostState.currentSnackbarData?.dismiss()
                    val res = snackbarHostState.showSnackbar(
                        message = "Deleted",
                        actionLabel = "Undo",
                        duration = SnackbarDuration.Short,
                    )
                    if (res == SnackbarResult.ActionPerformed) {
                        viewModel.undoDeleteItem(item.id)
                    } else {
                        viewModel.commitDeleteNow(item.id)
                    }
                }
            },
        )

        if (showSettings) {
            SettingsSheet(
                config = activeConfig,
                busy = ui.settingsBusy,
                error = ui.settingsError,
                onDismiss = { showSettings = false },
                onSave = { url, tok, dev ->
                    viewModel.saveSettings(url, tok, dev) {
                        showSettings = false
                    }
                },
                onClearHistory = {
                    viewModel.clearHistoryEverywhere { msg ->
                        showSettings = false
                        scope.launch { snackbarHostState.showSnackbar(msg) }
                    }
                },
                onDisconnect = {
                    showSettings = false
                    viewModel.disconnect()
                },
            )
        }
    }
}

@Composable
private fun SetupScreen(
    url: String,
    token: String,
    busy: Boolean,
    error: String?,
    onUrlChange: (String) -> Unit,
    onTokenChange: (String) -> Unit,
    onPasteToken: () -> Unit,
    onConnect: () -> Unit,
) {
    var showToken by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Ink.paper)
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
            .padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            color = Ink.lift,
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, Ink.hair),
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = "Chute",
                    fontFamily = Faces.sans,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.5).sp,
                    color = Ink.ink,
                )

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "SERVER",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        color = Ink.soft,
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = onUrlChange,
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        enabled = !busy,
                        placeholder = { Text(ChuteLogic.DEFAULT_SERVER_URL, color = Ink.soft) },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Next,
                        ),
                        shape = RoundedCornerShape(12.dp),
                        colors = chuteFieldColors(),
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "TOKEN",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 0.8.sp,
                            color = Ink.soft,
                        )
                        TextButton(
                            onClick = onPasteToken,
                            enabled = !busy,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ContentPaste,
                                contentDescription = null,
                                tint = Ink.mid,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(Modifier.width(4.dp))
                            Text("Paste", fontSize = 13.sp, color = Ink.mid)
                        }
                    }
                    OutlinedTextField(
                        value = token,
                        onValueChange = onTokenChange,
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        enabled = !busy,
                        visualTransformation = if (showToken) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { showToken = !showToken }) {
                                Icon(
                                    imageVector = if (showToken) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = if (showToken) "Hide token" else "Show token",
                                    tint = Ink.mid,
                                )
                            }
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            imeAction = ImeAction.Done,
                        ),
                        keyboardActions = KeyboardActions(onDone = { if (!busy) onConnect() }),
                        shape = RoundedCornerShape(12.dp),
                        colors = chuteFieldColors(),
                    )
                }

                if (error != null) {
                    Text(
                        text = error,
                        color = Ink.accent,
                        fontSize = 13.sp,
                    )
                }

                Button(
                    onClick = onConnect,
                    enabled = !busy && url.isNotBlank() && token.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Ink.accent,
                        contentColor = if (Ink.dark) Ink.paper else Color.White,
                        disabledContainerColor = Ink.frame,
                        disabledContentColor = Ink.paper,
                    ),
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = Ink.paper,
                            strokeWidth = 2.dp,
                        )
                    } else {
                        Text("Connect", fontSize = 15.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ConnectedScreen(
    config: ChuteConfig,
    items: List<ChuteItem>,
    outbox: List<OutboxEntry>,
    vaultState: VaultSessionState,
    ui: MainUiState,
    snackbarHostState: SnackbarHostState,
    onSelectTab: (AppTab) -> Unit,
    onRefresh: () -> Unit,
    onRetryConnection: () -> Unit,
    onOpenSettings: () -> Unit,
    onPasteClipboard: () -> Unit,
    onUploadUris: (List<android.net.Uri>) -> Unit,
    onUploadUrisToDrive: (List<android.net.Uri>) -> Unit,
    onSelectDriveSpace: (String) -> Unit,
    onOpenDriveFolder: (String) -> Unit,
    onNavigateDriveUp: () -> Unit,
    onRefreshDrive: () -> Unit,
    onOpenDriveNode: (DriveNode) -> Unit,
    onShareDriveLink: (DriveNode) -> Unit,
    onMoveDriveNode: (DriveNode, String) -> Unit,
    onDeleteDriveNode: (DriveNode) -> Unit,
    onUnlockVault: (String) -> Unit,
    onUnlockVaultWithMasterKey: (ByteArray) -> Unit,
    onCreateVault: (String) -> Unit,
    onLockVault: () -> Unit,
    onRefreshVault: () -> Unit,
    onCopySensitive: (String, String) -> Unit,
    onSaveVaultItem: (String?, String?, String, org.json.JSONObject, String) -> Unit,
    onDeleteVaultItem: (DecryptedVaultItem) -> Unit,
    onResolveApproval: (VaultApproval, Boolean) -> Unit,
    onRetryOutbox: (String) -> Unit,
    onDismissOutbox: (String) -> Unit,
    onCopyItem: (ChuteItem) -> Unit,
    onShareItem: (ChuteItem) -> Unit,
    onOpenItem: (ChuteItem) -> Unit,
    onDeleteItem: (ChuteItem) -> Unit,
) {
    var addMenuExpanded by remember { mutableStateOf(false) }

    val photoPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = 10),
    ) { uris ->
        if (uris.isNotEmpty()) {
            if (ui.activeTab == AppTab.SYNC || ui.activeTab == AppTab.CRATE) onUploadUrisToDrive(uris)
            else onUploadUris(uris)
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        if (uris.isNotEmpty()) {
            if (ui.activeTab == AppTab.SYNC || ui.activeTab == AppTab.CRATE) onUploadUrisToDrive(uris)
            else onUploadUris(uris)
        }
    }

    Scaffold(
        containerColor = Ink.paper,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Ink.lift)
                    .navigationBarsPadding(),
            ) {
                HorizontalDivider(thickness = 1.dp, color = Ink.hair)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(58.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val tabs = listOf(
                        AppTab.DROP to Icons.Rounded.WaterDrop,
                        AppTab.SYNC to Icons.Rounded.Sync,
                        AppTab.CRATE to Icons.Rounded.Inventory2,
                        AppTab.VAULT to Icons.Rounded.Security,
                    )
                    for ((tab, icon) in tabs) {
                        val selected = ui.activeTab == tab
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .clickable { onSelectTab(tab) }
                                .padding(vertical = 6.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .background(if (selected) Ink.accentSoft else Color.Transparent)
                                    .padding(horizontal = 14.dp, vertical = 3.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = icon,
                                    contentDescription = tab.label,
                                    tint = if (selected) Ink.accent else Ink.soft,
                                    modifier = Modifier.size(19.dp),
                                )
                            }
                            Text(
                                text = tab.label,
                                fontSize = 11.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                color = if (selected) Ink.ink else Ink.soft,
                            )
                        }
                    }
                }
            }
        },
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Ink.paper)
                    .statusBarsPadding(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp)
                        .padding(start = 18.dp, end = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Chute",
                        fontFamily = Faces.sans,
                        fontSize = 19.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = (-0.4).sp,
                        color = Ink.ink,
                    )
                    Spacer(Modifier.width(10.dp))
                    ConnectionDot(ui.connection)
                    Spacer(Modifier.weight(1f))

                    Box {
                        IconButton(onClick = { addMenuExpanded = true }) {
                            Icon(
                                imageVector = Icons.Rounded.Add,
                                contentDescription = "Send to Chute",
                                tint = Ink.ink,
                            )
                        }
                        DropdownMenu(
                            expanded = addMenuExpanded,
                            onDismissRequest = { addMenuExpanded = false },
                            containerColor = Ink.lift,
                        ) {
                            DropdownMenuItem(
                                text = { Text("Paste clipboard", color = Ink.ink) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.ContentPaste, null, tint = Ink.mid)
                                },
                                onClick = {
                                    addMenuExpanded = false
                                    onPasteClipboard()
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Photo", color = Ink.ink) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.PhotoLibrary, null, tint = Ink.mid)
                                },
                                onClick = {
                                    addMenuExpanded = false
                                    photoPicker.launch(
                                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("File", color = Ink.ink) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.FolderOpen, null, tint = Ink.mid)
                                },
                                onClick = {
                                    addMenuExpanded = false
                                    filePicker.launch(arrayOf("*/*"))
                                },
                            )
                        }
                    }

                    IconButton(onClick = onOpenSettings) {
                        Icon(
                            imageVector = Icons.Rounded.Settings,
                            contentDescription = "Settings",
                            tint = Ink.mid,
                        )
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = Ink.hair)
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (ui.connection == ConnectionIndicator.OFFLINE) {
                val host = ChuteLogic.extractHost(config.serverUrl)
                InlineBanner(
                    text = "Can't reach $host",
                    actionLabel = "Retry",
                    onAction = onRetryConnection,
                )
            } else if (ui.connection == ConnectionIndicator.UNAUTHORIZED) {
                InlineBanner(
                    text = "Token rejected",
                    actionLabel = "Settings",
                    onAction = onOpenSettings,
                )
            }

            ApprovalsBanner(
                approvals = vaultState.pendingApprovals,
                vaultUnlocked = vaultState.unlocked,
                onUnlockNeeded = { onSelectTab(AppTab.VAULT) },
                onApprove = { onResolveApproval(it, true) },
                onDeny = { onResolveApproval(it, false) },
            )

            when (ui.activeTab) {
                AppTab.DROP -> {
                    PullToRefreshBox(
                        isRefreshing = ui.refreshing,
                        onRefresh = onRefresh,
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        if (items.isEmpty() && outbox.isEmpty()) {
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
                                        text = "Nothing here yet",
                                        fontFamily = Faces.serif,
                                        fontSize = 18.sp,
                                        color = Ink.ink,
                                    )
                                    Text(
                                        text = "Copy on another device or tap + to send.",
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
                                items(outbox, key = { "outbox-${it.id}" }) { entry ->
                                    OutboxRow(
                                        entry = entry,
                                        onRetry = { onRetryOutbox(entry.id) },
                                        onDismiss = { onDismissOutbox(entry.id) },
                                    )
                                    HorizontalDivider(thickness = 1.dp, color = Ink.hair)
                                }
                                items(items, key = { it.id }) { item ->
                                    SwipeableItemRow(
                                        config = config,
                                        item = item,
                                        nowMs = ui.nowTickMs,
                                        busy = ui.busyItemId == item.id,
                                        onCopy = { onCopyItem(item) },
                                        onShare = { onShareItem(item) },
                                        onOpen = { onOpenItem(item) },
                                        onDelete = { onDeleteItem(item) },
                                    )
                                    HorizontalDivider(thickness = 1.dp, color = Ink.hair)
                                }
                            }
                        }
                    }
                }
                AppTab.SYNC, AppTab.CRATE -> {
                    DriveTabContent(
                        activeSpace = ui.activeDriveSpace,
                        prefix = ui.drivePrefix,
                        nodes = ui.driveNodes,
                        sharedSpaces = ui.sharedSpaces,
                        busy = ui.driveBusy,
                        nowMs = ui.nowTickMs,
                        onSelectSpace = onSelectDriveSpace,
                        onOpenFolder = onOpenDriveFolder,
                        onNavigateUp = onNavigateDriveUp,
                        onRefresh = onRefreshDrive,
                        onOpenNode = onOpenDriveNode,
                        onShareLink = onShareDriveLink,
                        onMoveNode = onMoveDriveNode,
                        onDeleteNode = onDeleteDriveNode,
                    )
                }
                AppTab.VAULT -> {
                    VaultTabContent(
                        vaultState = vaultState,
                        onUnlock = onUnlockVault,
                        onUnlockWithMasterKey = onUnlockVaultWithMasterKey,
                        onCreateVault = onCreateVault,
                        onLock = onLockVault,
                        onRefresh = onRefreshVault,
                        onCopySecret = onCopySensitive,
                        onSaveItem = onSaveVaultItem,
                        onDeleteItem = onDeleteVaultItem,
                    )
                }
            }
        }
    }
}

@Composable
private fun ConnectionDot(status: ConnectionIndicator) {
    when (status) {
        ConnectionIndicator.CONNECTED -> {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(Ink.active),
            )
        }
        ConnectionIndicator.RECONNECTING -> {
            val pulse = rememberInfiniteTransition(label = "reconnect")
            val alpha by pulse.animateFloat(
                initialValue = 0.25f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(900),
                    repeatMode = RepeatMode.Reverse,
                ),
                label = "alpha",
            )
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .alpha(alpha)
                    .border(1.5.dp, Ink.mid, CircleShape),
            )
        }
        ConnectionIndicator.OFFLINE, ConnectionIndicator.UNAUTHORIZED -> {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(Ink.accent),
            )
        }
    }
}

@Composable
private fun InlineBanner(
    text: String,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(Ink.lift)
            .clickable(onClick = onAction)
            .padding(horizontal = 18.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = "$text · $actionLabel",
            fontSize = 13.sp,
            color = Ink.accent,
            fontWeight = FontWeight.Medium,
        )
    }
    HorizontalDivider(thickness = 1.dp, color = Ink.hair)
}

@Composable
private fun OutboxRow(
    entry: OutboxEntry,
    onRetry: () -> Unit,
    onDismiss: () -> Unit,
) {
    val label = entry.filename
        ?: entry.text?.let { ChuteLogic.collapseSingleLine(it, 60) }
        ?: "Sending item"
    val failed = entry.status == OutboxEntry.STATUS_FAILED

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Ink.lift)
            .padding(horizontal = 16.dp, vertical = 10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    color = Ink.ink,
                    fontSize = 14.sp,
                )
                Text(
                    text = if (failed) entry.error ?: "Upload failed" else "Sending…",
                    color = if (failed) Ink.accent else Ink.soft,
                    fontSize = 12.sp,
                )
            }
            if (failed) {
                TextButton(onClick = onRetry) {
                    Text("Retry", color = Ink.ink, fontWeight = FontWeight.Medium)
                }
                IconButton(onClick = onDismiss, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.Rounded.Close, contentDescription = "Dismiss", tint = Ink.soft)
                }
            }
        }
        if (!failed) {
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(2.dp),
                color = Ink.mid,
                trackColor = Ink.hair,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
private fun SwipeableItemRow(
    config: ChuteConfig,
    item: ChuteItem,
    nowMs: Long,
    busy: Boolean,
    onCopy: () -> Unit,
    onShare: () -> Unit,
    onOpen: () -> Unit,
    onDelete: () -> Unit,
) {
    val dismissState = rememberSwipeToDismissBoxState()
    LaunchedEffect(dismissState.currentValue) {
        if (dismissState.currentValue == SwipeToDismissBoxValue.EndToStart) {
            onDelete()
            dismissState.snapTo(SwipeToDismissBoxValue.Settled)
        }
    }

    var menuOpen by remember { mutableStateOf(false) }

    SwipeToDismissBox(
        state = dismissState,
        enableDismissFromStartToEnd = false,
        enableDismissFromEndToStart = true,
        backgroundContent = {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Ink.accent)
                    .padding(horizontal = 20.dp),
                contentAlignment = Alignment.CenterEnd,
            ) {
                Icon(
                    imageVector = Icons.Rounded.DeleteOutline,
                    contentDescription = "Delete",
                    tint = Ink.paper,
                )
            }
        },
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(Ink.paper)
                .combinedClickable(
                    onClick = {
                        when (item.kind) {
                            "text" -> onCopy()
                            "url" -> onOpen()
                            else -> onShare()
                        }
                    },
                    onLongClick = { menuOpen = true },
                )
                .padding(start = 16.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                KindTile(config = config, item = item)
                Spacer(Modifier.width(12.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = ChuteLogic.formatPrimaryLine(item),
                        color = Ink.ink,
                        fontSize = 15.sp,
                        lineHeight = 20.sp,
                        maxLines = if (item.kind == "text") 2 else 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(3.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (item.kind == "url") {
                            val domain = ChuteLogic.extractHost(item.text ?: item.preview)
                            if (domain.isNotBlank()) {
                                Surface(
                                    color = Ink.block,
                                    shape = RoundedCornerShape(4.dp),
                                ) {
                                    Text(
                                        text = domain,
                                        fontFamily = Faces.mono,
                                        fontSize = 10.sp,
                                        color = Ink.mid,
                                        maxLines = 1,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                    )
                                }
                            }
                        }
                        Text(
                            text = ChuteLogic.formatAppMeta(item, nowMs),
                            color = Ink.soft,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier
                            .padding(horizontal = 14.dp)
                            .size(18.dp),
                        color = Ink.mid,
                        strokeWidth = 2.dp,
                    )
                } else {
                    when (item.kind) {
                        "text" -> {
                            IconButton(onClick = onCopy) {
                                Icon(Icons.Rounded.ContentCopy, "Copy", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                            IconButton(onClick = onShare) {
                                Icon(Icons.Rounded.Share, "Share", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                        }
                        "url" -> {
                            IconButton(onClick = onOpen) {
                                Icon(Icons.AutoMirrored.Rounded.OpenInNew, "Open", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                            IconButton(onClick = onShare) {
                                Icon(Icons.Rounded.Share, "Share", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                        }
                        else -> {
                            IconButton(onClick = onOpen) {
                                Icon(Icons.AutoMirrored.Rounded.OpenInNew, "Open", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                            IconButton(onClick = onShare) {
                                Icon(Icons.Rounded.Share, "Share", tint = Ink.mid, modifier = Modifier.size(19.dp))
                            }
                        }
                    }
                }
            }

            DropdownMenu(
                expanded = menuOpen,
                onDismissRequest = { menuOpen = false },
                containerColor = Ink.lift,
            ) {
                if (item.kind == "text" || item.kind == "url") {
                    DropdownMenuItem(
                        text = { Text("Copy", color = Ink.ink) },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, null, tint = Ink.mid) },
                        onClick = {
                            menuOpen = false
                            onCopy()
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text("Share", color = Ink.ink) },
                    leadingIcon = { Icon(Icons.Rounded.Share, null, tint = Ink.mid) },
                    onClick = {
                        menuOpen = false
                        onShare()
                    },
                )
                if (item.kind != "text") {
                    DropdownMenuItem(
                        text = { Text("Open", color = Ink.ink) },
                        leadingIcon = { Icon(Icons.AutoMirrored.Rounded.OpenInNew, null, tint = Ink.mid) },
                        onClick = {
                            menuOpen = false
                            onOpen()
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text("Delete", color = Ink.accent) },
                    leadingIcon = { Icon(Icons.Rounded.DeleteOutline, null, tint = Ink.accent) },
                    onClick = {
                        menuOpen = false
                        onDelete()
                    },
                )
            }
        }
    }
}

@Composable
private fun KindTile(config: ChuteConfig, item: ChuteItem) {
    val shape = RoundedCornerShape(8.dp)
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(shape)
            .background(Ink.block),
        contentAlignment = Alignment.Center,
    ) {
        when (item.kind) {
            "text" -> Icon(
                imageVector = Icons.AutoMirrored.Rounded.Notes,
                contentDescription = null,
                tint = Ink.mid,
                modifier = Modifier.size(20.dp),
            )
            "url" -> Icon(
                imageVector = Icons.Rounded.Link,
                contentDescription = null,
                tint = Ink.mid,
                modifier = Modifier.size(20.dp),
            )
            "image" -> {
                Icon(
                    imageVector = Icons.Rounded.Image,
                    contentDescription = null,
                    tint = Ink.soft,
                    modifier = Modifier.size(18.dp),
                )
                AsyncImage(
                    model = "${config.serverUrl}/api/items/${item.id}/content",
                    contentDescription = item.filename ?: "Image",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize(),
                )
            }
            else -> Text(
                text = ChuteLogic.fileExtensionBadge(item.filename, item.mime),
                fontFamily = Faces.mono,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                color = Ink.mid,
                maxLines = 1,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsSheet(
    config: ChuteConfig,
    busy: Boolean,
    error: String?,
    onDismiss: () -> Unit,
    onSave: (String, String, String) -> Unit,
    onClearHistory: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var url by remember(config.serverUrl) { mutableStateOf(config.serverUrl) }
    var token by remember(config.token) { mutableStateOf(config.token) }
    var deviceName by remember(config.deviceName) { mutableStateOf(config.deviceName) }
    var showToken by remember { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    val context = LocalContext.current

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            containerColor = Ink.lift,
            titleContentColor = Ink.ink,
            textContentColor = Ink.mid,
            title = { Text("Clear history everywhere?", fontFamily = Faces.serif) },
            text = { Text("This deletes every item on the server and all connected devices.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmClear = false
                        onClearHistory()
                    },
                ) {
                    Text("Clear", color = Ink.accent, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) {
                    Text("Cancel", color = Ink.mid)
                }
            },
        )
    }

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
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "Settings",
                fontFamily = Faces.serif,
                fontSize = 22.sp,
                color = Ink.ink,
            )

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("SERVER", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp, color = Ink.soft)
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    colors = chuteFieldColors(),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("TOKEN", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp, color = Ink.soft)
                    TextButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val pasted = cm.primaryClip?.takeIf { it.itemCount > 0 }
                                ?.getItemAt(0)?.coerceToText(context)?.toString()
                            if (!pasted.isNullOrBlank()) {
                                val parsed = ChuteLogic.parseSetupLink(pasted)
                                if (parsed != null) {
                                    url = parsed.serverUrl
                                    token = parsed.token
                                } else {
                                    token = pasted.trim()
                                }
                            }
                        },
                        enabled = !busy,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    ) {
                        Text("Paste", fontSize = 13.sp, color = Ink.mid)
                    }
                }
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !busy,
                    visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showToken = !showToken }) {
                            Icon(
                                imageVector = if (showToken) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = null,
                                tint = Ink.mid,
                            )
                        }
                    },
                    shape = RoundedCornerShape(12.dp),
                    colors = chuteFieldColors(),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("DEVICE NAME", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp, color = Ink.soft)
                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    colors = chuteFieldColors(),
                )
            }

            if (error != null) {
                Text(text = error, color = Ink.accent, fontSize = 13.sp)
            }

            Button(
                onClick = { onSave(url, token, deviceName) },
                enabled = !busy && url.isNotBlank() && token.isNotBlank(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp),
                shape = RoundedCornerShape(23.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Ink.ink,
                    contentColor = Ink.paper,
                ),
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = Ink.paper, strokeWidth = 2.dp)
                } else {
                    Text("Save", fontWeight = FontWeight.Medium)
                }
            }

            HorizontalDivider(thickness = 1.dp, color = Ink.hair)

            TextButton(
                onClick = {
                    runCatching {
                        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                            data = Uri.parse("package:${context.packageName}")
                        }
                        context.startActivity(intent)
                    }
                },
                modifier = Modifier.align(Alignment.Start),
            ) {
                Text("Enable Android System Autofill", color = Ink.ink, fontWeight = FontWeight.Medium)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(onClick = { confirmClear = true }, enabled = !busy) {
                    Text("Clear history everywhere", color = Ink.accent)
                }
                TextButton(onClick = onDisconnect, enabled = !busy) {
                    Text("Disconnect", color = Ink.mid)
                }
            }

            Text(
                text = "Chute ${BuildConfig.VERSION_NAME}",
                fontFamily = Faces.mono,
                fontSize = 11.sp,
                color = Ink.soft,
                modifier = Modifier.align(Alignment.CenterHorizontally),
            )
        }
    }
}

@Composable
private fun chuteFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = Ink.ink,
    unfocusedTextColor = Ink.ink,
    focusedContainerColor = Ink.paper,
    unfocusedContainerColor = Ink.paper,
    focusedBorderColor = Ink.ink,
    unfocusedBorderColor = Ink.frame,
    cursorColor = Ink.ink,
)
