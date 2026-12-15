# Keep JNI bridge and callback interface intact for native Rust invocations
-keep class fans.itachi.meshharbor.core.NativeBridge {
    *;
}
-keep interface fans.itachi.meshharbor.core.NativeCallbacks {
    *;
}
-keep class * implements fans.itachi.meshharbor.core.NativeCallbacks {
    public boolean protectFd(int);
    public void onEvent(java.lang.String);
    public void onVideoFrame(byte[], long, boolean);
    public void onRemoteInput(java.lang.String);
    public void onSshData(java.lang.String, byte[]);
}

# Keep kotlinx.serialization classes
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class fans.itachi.meshharbor.**$$serializer { *; }
-keepclassmembers class fans.itachi.meshharbor.** {
    *** Companion;
}
-keepclasseswithmembers class fans.itachi.meshharbor.** {
    kotlinx.serialization.KSerializer serializer(...);
}
