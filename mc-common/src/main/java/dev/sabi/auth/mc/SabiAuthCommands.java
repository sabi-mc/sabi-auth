package dev.sabi.auth.mc;

import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import dev.sabi.auth.AuthServer;
import java.io.IOException;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;

/**
 * /sabiauth and the chat message with the link code: the same Minecraft API in the NeoForge 1.21.1 and Forge 1.20.1
 * builds, which both compile this directory. (Fabric 1.21.11 has its own copy: Mojang changed the permission API.)
 */
public final class SabiAuthCommands {
    private SabiAuthCommands() {}

    public static Component linkMessage(String code) {
        String[] text = AuthServer.linkMessage(code);
        return Component.literal(text[0])
                .append(Component.literal(text[1]).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                .append(Component.literal(text[2]));
    }

    interface NameAction { boolean run(String name) throws IOException; }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher, AuthServer auth) {
        dispatcher.register(Commands.literal("sabiauth").requires(s -> s.hasPermission(Commands.LEVEL_ADMINS))
                .then(playerAction("reset", auth::reset, false, "Key of %s reset.", "%s has no registered key."))
                .then(playerAction("ban", auth::ban, true, "%s banned (key and Discord account).", "%s has no key or Discord account."))
                .then(playerAction("unban", auth::unban, false, "%s unbanned.", "%s is not banned."))
                .then(playerAction("unlink", auth::unlink, false, "%s unlinked from Discord.", "%s is not linked."))
                .then(playerAction("approve", auth::approve, false, "%s let in without Discord.", "%s is not waiting."))
                .then(playerAction("deny", auth::deny, false, "%s turned away.", "%s is not waiting."))
                .then(Commands.literal("config").executes(ctx -> reply(ctx.getSource(), auth::config))
                        .then(Commands.argument("setting", StringArgumentType.word())
                                .suggests((ctx, b) -> SharedSuggestionProvider.suggest(AuthServer.SETTINGS.keySet(), b))
                                .then(Commands.argument("value", StringArgumentType.greedyString()).executes(ctx -> reply(ctx.getSource(),
                                        () -> auth.setConfig(StringArgumentType.getString(ctx, "setting"),
                                                StringArgumentType.getString(ctx, "value"), ctx.getSource().getTextName()))))))
                .then(Commands.literal("pending").executes(ctx -> reply(ctx.getSource(), auth::pending)))
                .then(Commands.literal("redeem").then(Commands.argument("code", StringArgumentType.word())
                        .then(Commands.argument("discord", StringArgumentType.word()).executes(ctx -> {
                            String result = auth.redeem(StringArgumentType.getString(ctx, "code"), StringArgumentType.getString(ctx, "discord"));
                            ctx.getSource().sendSuccess(() -> Component.literal(result), false);
                            return result.startsWith("OK") ? 1 : 0;
                        })))));
    }

    interface Text { String get() throws IOException; }

    private static int reply(CommandSourceStack source, Text text) {
        try {
            String t = text.get();
            source.sendSuccess(() -> Component.literal(t), false);
            return 1;
        } catch (IllegalArgumentException e) {
            source.sendFailure(Component.literal(e.getMessage()));
        } catch (IOException e) {
            AuthServer.LOG.error("Sabi Auth: can't read or save config", e);
            source.sendFailure(Component.literal("Can't read or save config, see the server log."));
        }
        return 0;
    }

    private static LiteralArgumentBuilder<CommandSourceStack> playerAction(String action, NameAction op, boolean kick,
                                                                           String done, String nothing) {
        return Commands.literal(action).then(Commands.argument("player", StringArgumentType.word())
                .suggests((ctx, builder) -> SharedSuggestionProvider.suggest(ctx.getSource().getServer().getPlayerNames(), builder))
                .executes(ctx -> {
                    String name = StringArgumentType.getString(ctx, "player");
                    CommandSourceStack source = ctx.getSource();
                    try {
                        if (!op.run(name)) {
                            source.sendFailure(Component.literal(nothing.formatted(name)));
                            return 0;
                        }
                    } catch (IOException e) {
                        AuthServer.LOG.error("Sabi Auth: can't save key store", e);
                        source.sendFailure(Component.literal("Can't save the key store, see the server log."));
                        return 0;
                    }
                    AuthServer.LOG.info("Sabi Auth: {} {} by {}", action, name, source.getTextName());
                    ServerPlayer online = source.getServer().getPlayerList().getPlayerByName(name);
                    if (kick && online != null) online.connection.disconnect(Component.literal(AuthServer.banned()));
                    source.sendSuccess(() -> Component.literal(done.formatted(name)), true);
                    return 1;
                }));
    }
}
