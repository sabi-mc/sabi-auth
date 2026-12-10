stonecutter active "1.21.11"

stonecutter parameters {
    replacements {
        string(current.parsed >= "1.21.11") {
            replace("ResourceLocation", "Identifier")
        }
        string(current.parsed >= "26.1") {
            replace("classTweaker v2 named", "classTweaker v2 official")
            // Fabric API networking renames for 26.x
            replace("PayloadTypeRegistry.configurationS2C()", "PayloadTypeRegistry.clientboundConfiguration()")
            replace("PayloadTypeRegistry.configurationC2S()", "PayloadTypeRegistry.serverboundConfiguration()")
            replace("ServerConfigurationNetworking.createS2CPacket(", "ServerConfigurationNetworking.createClientboundPacket(")
            replace("context.networkHandler()", "context.packetListener()")
            replace("Minecraft.getInstance().screen instanceof", "Minecraft.getInstance().gui.screen() instanceof")
        }
    }
}
