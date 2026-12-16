package dev.sabi.auth.fabric;

import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import dev.sabi.auth.AuthServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;

/** Fabric layer: packets and events only, all logic is in {@link AuthServer}. Packets: ConfigPhase / LoginPhase. */
public final class SabiAuthFabric implements ModInitializer {
    private AuthServer auth;

    @Override
    public void onInitialize() {
        // Also runs on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        try {
            auth = new AuthServer(FabricLoader.getInstance().getConfigDir().resolve("sabiauth"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }

        //? if >=1.20.5 {
        ConfigPhase.init(auth);
        //?} else
        //LoginPhase.init(auth);
        ServerTickEvents.END_SERVER_TICK.register(server -> auth.tick());
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            ServerPlayer player = handler.getPlayer();
            String code = auth.linkCode(profileName(player.getGameProfile()));
            if (code != null) player.sendSystemMessage(linkMessage(code));
        });

        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) ->
                //? if >=1.21.11 {
                dispatcher.register(command(Commands.literal("sabiauth").requires(Commands.hasPermission(Commands.LEVEL_ADMINS)))));
                //?} else {
                /*dispatcher.register(command(Commands.literal("sabiauth").requires(s -> s.hasPermission(Commands.LEVEL_ADMINS)))));
                *///?}
    }

    /** GameProfile became a record in 1.21.9. */
    static String profileName(com.mojang.authlib.GameProfile profile) {
        //? if >=1.21.9 {
        return profile.name();
        //?} else {
        /*return profile.getName();
        *///?}
    }

    static Component linkMessage(String code) {
        String[] text = AuthServer.linkMessage(code);
        return Component.literal(text[0])
                .append(Component.literal(text[1]).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                .append(Component.literal(text[2]));
    }

    // ---------------------------------------------------------------- commands

    interface NameAction { boolean run(String name) throws IOException; }

    private LiteralArgumentBuilder<CommandSourceStack> command(LiteralArgumentBuilder<CommandSourceStack> root) {
        return root
                .then(playerAction("reset", auth::reset, false, "Key of %s reset.", "%s has no registered key."))
                .then(playerAction("ban", auth::ban, true, "%s banned (key and Discord account).", "%s has no key or Discord account."))
                .then(playerAction("unban", auth::unban, false, "%s unbanned.", "%s is not banned."))
                .then(playerAction("unlink", auth::unlink, false, "%s unlinked from Discord.", "%s is not linked."))
                .then(playerAction("approve", auth::approve, false, "%s let in without Discord.", "%s is not waiting."))
                .then(playerAction("deny", auth::deny, false, "%s turned away.", "%s is not waiting."))
                // /sabiauth config: one status line; /sabiauth config <setting> <value>: save and apply now
                .then(Commands.literal("config").executes(ctx -> reply(ctx.getSource(), auth::config))
                        .then(Commands.argument("setting", StringArgumentType.word())
                                .suggests((ctx, b) -> SharedSuggestionProvider.suggest(AuthServer.SETTINGS.keySet(), b))
                                .then(Commands.argument("value", StringArgumentType.greedyString()).executes(ctx -> reply(ctx.getSource(),
                                        () -> auth.setConfig(StringArgumentType.getString(ctx, "setting"),
                                                StringArgumentType.getString(ctx, "value"), ctx.getSource().getTextName()))))))
                .then(Commands.literal("pending").executes(ctx -> reply(ctx.getSource(), auth::pending)))
                // Used by the Discord bot: /sabiauth redeem <code> <discord user id>
                .then(Commands.literal("redeem").then(Commands.argument("code", StringArgumentType.word())
                        .then(Commands.argument("discord", StringArgumentType.word()).executes(ctx -> {
                            String result = auth.redeem(StringArgumentType.getString(ctx, "code"), StringArgumentType.getString(ctx, "discord"));
                            ctx.getSource().sendSuccess(() -> Component.literal(result), false);
                            return result.startsWith("OK") ? 1 : 0;
                        }))));
    }

    interface Text { String get() throws IOException; }

    /** One line of feedback; a bad setting or an I/O error becomes a failure message. */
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

    /** /sabiauth &lt;action&gt; &lt;player&gt;: works for offline players too, online names are suggested. */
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
