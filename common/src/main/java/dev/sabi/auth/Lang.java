package dev.sabi.auth;

/** What players see (kick reasons, connect screen, chat) in the server admin's language: config language=en|uk. */
public final class Lang {
    private static volatile boolean uk;

    private Lang() {}

    static void set(String language) { uk = "uk".equals(language); }

    public static String t(String en, String uk) { return Lang.uk ? uk : en; }
}
