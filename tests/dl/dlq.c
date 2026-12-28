// libdlq: a plugin that links @rpath/libdlp.dylib with no LC_RPATH leading there; dyld binds it to the loaded libdlp by install name.
extern int dlp_opened;
int dlp_value(void);
int dlq_value(void) { return dlp_value() + dlp_opened; }
