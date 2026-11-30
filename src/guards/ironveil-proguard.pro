# IronVeil Aggressive R8 / ProGuard Rules for Android
# Include in build.gradle: proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'ironveil-proguard.pro'

-optimizationpasses 5
-allowaccessmodification
-repackageclasses 'o'
-overloadaggressively
-flattenpackagehierarchy 'a'

# Strip all logging calls so AI agents & JADX lose semantic context
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int i(...);
    public static int w(...);
    public static int d(...);
    public static int e(...);
}

# Remove source file names and line numbers from stack traces
-renamesourcefileattribute SourceFile
-keepattributes !SourceFile,!LineNumberTable
