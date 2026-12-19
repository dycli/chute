# Keep WorkManager workers instantiated by reflection.
-keep class is.su.chute.UploadWorker { *; }
-keep class is.su.chute.WidgetSyncWorker { *; }
-keep class is.su.chute.ChuteWidgetProvider { *; }
-keep class is.su.chute.ChuteTileService { *; }
-keep class is.su.chute.HandoffActivity { *; }
-keep class is.su.chute.MainActivity { *; }
-keep class is.su.chute.ChuteAutofillService { *; }
-keep class is.su.chute.AutofillUnlockActivity { *; }
-keep class is.su.chute.ChuteCredentialProviderService { *; }
-keep class is.su.chute.CredentialProviderActivity { *; }

# OkHttp optional platform integrations.
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
