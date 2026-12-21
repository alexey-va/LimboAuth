/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.listener;

import com.google.common.cache.CacheBuilder;
import com.google.common.cache.CacheLoader;
import com.google.common.cache.LoadingCache;
import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.stmt.UpdateBuilder;
import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent.PreLoginComponentResult;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.util.UuidUtils;
import com.velocitypowered.proxy.connection.MinecraftConnection;
import com.velocitypowered.proxy.connection.client.ConnectedPlayer;
import com.velocitypowered.proxy.connection.client.InitialInboundConnection;
import com.velocitypowered.proxy.connection.client.LoginInboundConnection;
import io.netty.util.AttributeKey;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.net.InetSocketAddress;
import java.sql.SQLException;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import net.elytrium.commons.utils.reflection.ReflectionException;
import net.elytrium.limboapi.api.event.LoginLimboRegisterEvent;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.LimboAuth.CachedPremiumUser;
import net.elytrium.limboauth.LimboAuth.PremiumResponse;
import net.elytrium.limboauth.LimboAuth.PremiumState;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.floodgate.FloodgateApiHolder;
import net.elytrium.limboauth.handler.AuthSessionHandler;
import net.elytrium.limboauth.launcher.GtnhJoinStore;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;
import net.kyori.adventure.text.Component;

// TODO: Customizable events priority
public class AuthListener {

  private static final MethodHandle DELEGATE_FIELD;
  private static final AttributeKey<UUID> VERIFIED_MOJANG_UUID = AttributeKey.valueOf("limboauth.ruscrafting.mojang");
  private static final AttributeKey<Boolean> REQUIRE_FRESH_AUTH = AttributeKey.valueOf("limboauth.ruscrafting.require-fresh-auth");
  private static final AttributeKey<Boolean> REJECTED_PROFILE = AttributeKey.valueOf("limboauth.ruscrafting.rejected-profile");
  //private static final MethodHandle LOGIN_FIELD;

  private final LimboAuth plugin;
  private final Dao<RegisteredPlayer, String> playerDao;
  private final FloodgateApiHolder floodgateApi;
  private final Component errorOccurred;
  private final LauncherLogin launcher;
  private final LoadingCache<String, PremiumResponse> mojangProfiles;

  public AuthListener(LimboAuth plugin, Dao<RegisteredPlayer, String> playerDao, FloodgateApiHolder floodgateApi) {
    this.plugin = plugin;
    this.playerDao = playerDao;
    this.floodgateApi = floodgateApi;
    this.launcher = new LauncherLogin(plugin.getLauncherSessions());
    this.mojangProfiles = CacheBuilder.newBuilder().maximumSize(4096).expireAfterWrite(1, TimeUnit.MINUTES)
        .build(CacheLoader.from(plugin::isPremiumExternal));

    this.errorOccurred = LimboAuth.getSerializer().deserialize(Settings.IMP.MAIN.STRINGS.ERROR_OCCURRED);
  }

  @Subscribe(order = PostOrder.LATE)
  public void onPreLoginEvent(PreLoginEvent event) {
    // Ignore this event if it is was denied by other plugin
    if (!event.getResult().isAllowed()) {
      return;
    }

    try {
      if (this.launcher.preLogin(event)) {
        return;
      }
      String username = event.getUsername();
      if (this.routeExplicitPasswordLogin(event, username)) {
        return;
      }
      if (!event.getResult().isForceOfflineMode()) {
        if (this.routePasswordProfile(event, username)) {
          return;
        }
        if (this.plugin.isPremium(username)) {
          event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());

          try {
            if (!Settings.IMP.MAIN.ONLINE_MODE_NEED_AUTH_STRICT) {
              CachedPremiumUser premiumUser = this.plugin.getPremiumCache(username);
              MinecraftConnection connection = getConnection(event.getConnection());
              if (!connection.isClosed() && premiumUser != null && !premiumUser.isForcePremium()
                  && this.plugin.isPremiumInternal(username.toLowerCase(Locale.ROOT)).getState() == PremiumState.UNKNOWN) {
                this.plugin.getPendingLogins().add(username);

                // As Velocity doesnt have any events for our usecase, just inject into netty
                connection.getChannel().closeFuture().addListener(future -> {
                  // Player has failed premium verfication client-side, mark as offline-mode
                  if (this.plugin.getPendingLogins().remove(username)) {
                    this.plugin.setPremiumCacheLowercased(username.toLowerCase(Locale.ROOT), false);
                  }
                });
              }
            }
          } catch (Throwable throwable) {
            throw new IllegalStateException("failed to track authentication process", throwable);
          }
        } else {
          event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
        }
      } else {
        try {
          MinecraftConnection connection = getConnection(event.getConnection());
          if (!connection.isClosed()) {
            this.plugin.saveForceOfflineMode(username);

            // As Velocity doesnt have any events for our usecase, just inject into netty
            connection.getChannel().closeFuture().addListener(future -> {
              this.plugin.unsetForcedPreviously(username);
            });
          }
        } catch (Throwable throwable) {
          throw new IllegalStateException("failed to track client disconnection", throwable);
        }
      }
    } catch (Throwable throwable) {
      event.setResult(PreLoginComponentResult.denied(this.errorOccurred));
      throw throwable;
    }
  }

  private boolean routeExplicitPasswordLogin(PreLoginEvent event, String username) {
    String host = Settings.IMP.MAIN.PASSWORD_LOGIN_HOST;
    String requestedHost = event.getConnection().getVirtualHost().map(InetSocketAddress::getHostString).orElse("");
    if (host.isEmpty() || !(host.equalsIgnoreCase(requestedHost) || (host + ".").equalsIgnoreCase(requestedHost))) {
      return false;
    }
    RegisteredPlayer account = AuthSessionHandler.fetchInfo(this.playerDao, username);
    if (!useSavedJavaProfiles() || event.getResult().isOnlineModeAllowed()
        || account == null || account.getSavedUuid() == null || account.getHash().isEmpty()) {
      event.setResult(PreLoginComponentResult.denied(Component.text("Для входа по этому адресу нужен игровой пароль RusCrafting.")));
      return true;
    }
    getConnection(event.getConnection()).getChannel().attr(REQUIRE_FRESH_AUTH).set(true);
    event.setResult(PreLoginComponentResult.forceOfflineMode());
    return true;
  }

  private boolean routePasswordProfile(PreLoginEvent event, String username) {
    if (event.getResult().isOnlineModeAllowed()) {
      return true;
    }
    if (!useSavedJavaProfiles()) {
      return false;
    }
    RegisteredPlayer account = AuthSessionHandler.fetchInfo(this.playerDao, username);
    if (account == null || account.getHash().isEmpty() || account.getUuid().isEmpty()) {
      return false;
    }

    UUID offeredId = event.getUniqueId();
    UUID registeredMojangId = account.getMojangUuid();
    UUID mojangId = registeredMojangId;
    if (mojangId == null && offeredId != null && offeredId.version() == 4) {
      mojangId = this.mojangProfiles.getUnchecked(account.getLowercaseNickname()).getUuid();
    }
    boolean requestMojangProof = mojangId != null && mojangId.equals(offeredId);
    if (registeredMojangId != null || requestMojangProof) {
      getConnection(event.getConnection()).getChannel().attr(REQUIRE_FRESH_AUTH).set(true);
    }
    // Login Start is untrusted. This only chooses the handshake. Each path checks its own proof.
    event.setResult(requestMojangProof ? PreLoginComponentResult.forceOnlineMode() : PreLoginComponentResult.forceOfflineMode());
    return true;
  }

  public static boolean useSavedJavaProfiles() {
    return Settings.IMP.MAIN.SAVE_UUID && Settings.IMP.MAIN.SAVE_PREMIUM_ACCOUNTS
        && !Settings.IMP.MAIN.FORCE_OFFLINE_UUID && !Settings.IMP.MAIN.FORCE_OFFLINE_MODE
        && !Settings.IMP.MAIN.ONLINE_MODE_NEED_AUTH && Settings.IMP.MAIN.ONLINE_MODE_NEED_AUTH_STRICT
        && (!Settings.IMP.MAIN.MOD.ENABLED || !Settings.IMP.MAIN.MOD.LOGIN_ONLY_BY_MOD);
  }

  public static UUID getVerifiedMojangUuid(Player player) {
    return getConnection(player).getChannel().attr(VERIFIED_MOJANG_UUID).get();
  }

  public static GtnhJoinStore.Link pendingLink(Player player) {
    return LauncherLogin.pendingLink(player);
  }

  public static boolean requiresFreshPassword(Player player) {
    return Boolean.TRUE.equals(getConnection(player).getChannel().attr(REQUIRE_FRESH_AUTH).get());
  }

  static MinecraftConnection getConnection(InboundConnection inbound) {
    if (inbound instanceof ConnectedPlayer player) {
      return player.getConnection();
    }
    if (inbound instanceof InitialInboundConnection initial) {
      return initial.getConnection();
    }
    try {
      InitialInboundConnection initial = (InitialInboundConnection) DELEGATE_FIELD.invokeExact((LoginInboundConnection) inbound);
      return initial.getConnection();
    } catch (Throwable throwable) {
      throw new IllegalStateException("Unable to identify the Minecraft connection", throwable);
    }
  }

  // Temporarily disabled because some clients send UUID version 4 (random UUID) even if the player is cracked
  /*
  private boolean isPremiumByIdentifiedKey(InboundConnection inbound) throws Throwable {
    LoginInboundConnection inboundConnection = (LoginInboundConnection) inbound;
    InitialInboundConnection initialInbound = (InitialInboundConnection) DELEGATE_FIELD.invokeExact(inboundConnection);
    MinecraftConnection connection = initialInbound.getConnection();
    InitialLoginSessionHandler handler = (InitialLoginSessionHandler) connection.getSessionHandler();

    ServerLogin packet = (ServerLogin) LOGIN_FIELD.invokeExact(handler);
    if (packet == null) {
      return false;
    }

    UUID holder = packet.getHolderUuid();
    if (holder == null) {
      return false;
    }

    return holder.version() != 3;
  }
  */

  @Subscribe
  public void onPostLogin(PostLoginEvent event) {
    UUID uuid = event.getPlayer().getUniqueId();
    Runnable postLoginTask = this.plugin.getPostLoginTasks().remove(uuid);
    if (postLoginTask != null) {
      // We need to delay for player's client to finish switching the server, it takes a little time.
      this.plugin.getServer().getScheduler()
          .buildTask(this.plugin, postLoginTask)
          .delay(Settings.IMP.MAIN.PREMIUM_AND_FLOODGATE_MESSAGES_DELAY, TimeUnit.MILLISECONDS)
          .schedule();
    }
  }

  @Subscribe
  public void onLoginLimboRegister(LoginLimboRegisterEvent event) {
    if (hasRejectedProfile(event.getPlayer())) {
      disconnectProfile(event.getPlayer());
      return;
    }
    if (this.launcher.handles(event.getPlayer())) {
      if (!this.launcher.authenticated(event.getPlayer())) {
        this.launcher.reject(event.getPlayer());
      } else if (pendingLink(event.getPlayer()) != null) {
        event.addOnJoinCallback(() -> this.plugin.authPlayer(event.getPlayer()));
      }
      // Keep other plugins' Limbo callbacks. This connection must never seed the ordinary IP login cache.
      return;
    }
    // Player has completed online-mode authentication, can be sure that the player has premium account
    if (event.getPlayer().isOnlineMode()) {
      CachedPremiumUser premiumUser = this.plugin.getPremiumCache(event.getPlayer().getUsername());
      if (premiumUser != null) {
        premiumUser.setForcePremium(true);
      }

      this.plugin.getPendingLogins().remove(event.getPlayer().getUsername());
    }

    if (requiresFreshPassword(event.getPlayer()) || this.plugin.needAuth(event.getPlayer())) {
      event.addOnJoinCallback(() -> this.plugin.authPlayer(event.getPlayer()));
    }
  }

  @Subscribe(order = PostOrder.FIRST)
  public void onGameProfileRequest(GameProfileRequestEvent event) {
    if (this.launcher.gameProfile(event)) {
      return;
    }
    try {
      this.applySavedProfile(event);
    } catch (RuntimeException e) {
      disconnectProfile(event.getConnection());
      throw e;
    }
  }

  private void applySavedProfile(GameProfileRequestEvent event) {
    if (Settings.IMP.MAIN.SAVE_UUID && (this.floodgateApi == null || !this.floodgateApi.isFloodgatePlayer(event.getOriginalProfile().getId()))) {
      UUID originalId = event.getOriginalProfile().getId();
      RegisteredPlayer named = AuthSessionHandler.fetchInfo(this.playerDao, event.getUsername());
      if (event.isOnlineMode() && useSavedJavaProfiles()) {
        UUID firstId = getConnection(event.getConnection()).getChannel().attr(VERIFIED_MOJANG_UUID).setIfAbsent(originalId);
        if (firstId != null) {
          originalId = firstId;
        }
      }
      RegisteredPlayer registeredPlayer = AuthSessionHandler.fetchInfo(this.playerDao, originalId);
      if (event.isOnlineMode() && useSavedJavaProfiles() && named != null) {
        UUID linkedMojangId = named.getMojangUuid();
        if ((linkedMojangId != null && !linkedMojangId.equals(originalId))
            || (registeredPlayer != null && !named.getLowercaseNickname().equals(registeredPlayer.getLowercaseNickname()))) {
          disconnectProfile(event.getConnection());
          return;
        }
        if (!named.getHash().isEmpty()) {
          getConnection(event.getConnection()).getChannel().attr(REQUIRE_FRESH_AUTH).set(true);
        }
      }

      if (registeredPlayer != null && !registeredPlayer.getUuid().isEmpty()) {
        event.setGameProfile(event.getOriginalProfile().withId(registeredPlayer.getSavedUuid()));
        return;
      }
      registeredPlayer = named;

      if (registeredPlayer != null) {
        String currentUuid = registeredPlayer.getUuid();

        if (currentUuid.isEmpty()) {
          try {
            registeredPlayer.setUuid(event.getGameProfile().getId().toString());
            this.playerDao.update(registeredPlayer);
          } catch (SQLException e) {
            throw new SQLRuntimeException(e);
          }
        } else {
          event.setGameProfile(event.getOriginalProfile().withId(registeredPlayer.getSavedUuid()));
        }
      }
    } else if (event.isOnlineMode()) {
      try {
        UpdateBuilder<RegisteredPlayer, String> updateBuilder = this.playerDao.updateBuilder();
        updateBuilder.where().eq(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, event.getUsername().toLowerCase(Locale.ROOT));
        updateBuilder.updateColumnValue(RegisteredPlayer.HASH_FIELD, "");
        updateBuilder.update();
      } catch (SQLException e) {
        throw new SQLRuntimeException(e);
      }
    }

    if (Settings.IMP.MAIN.FORCE_OFFLINE_UUID) {
      event.setGameProfile(event.getOriginalProfile().withId(UuidUtils.generateOfflinePlayerUuid(event.getUsername())));
    }

    if (!event.isOnlineMode() && !Settings.IMP.MAIN.OFFLINE_MODE_PREFIX.isEmpty()) {
      event.setGameProfile(event.getOriginalProfile().withName(Settings.IMP.MAIN.OFFLINE_MODE_PREFIX + event.getUsername()));
    }

    if (event.isOnlineMode() && !Settings.IMP.MAIN.ONLINE_MODE_PREFIX.isEmpty()) {
      event.setGameProfile(event.getOriginalProfile().withName(Settings.IMP.MAIN.ONLINE_MODE_PREFIX + event.getUsername()));
    }
  }

  private static void disconnectProfile(InboundConnection inbound) {
    getConnection(inbound).getChannel().attr(REJECTED_PROFILE).set(true);
    Component reason = Component.text("Лицензия Minecraft и ник связаны с разными игровыми профилями RusCrafting.");
    if (inbound instanceof LoginInboundConnection connection) {
      connection.disconnect(reason);
    } else if (inbound instanceof Player player) {
      player.disconnect(reason);
    } else if (inbound instanceof InitialInboundConnection connection) {
      connection.disconnect(reason);
    }
  }

  private static boolean hasRejectedProfile(InboundConnection inbound) {
    return Boolean.TRUE.equals(getConnection(inbound).getChannel().attr(REJECTED_PROFILE).get());
  }

  @Subscribe(order = PostOrder.LAST)
  public void onLogin(LoginEvent event) {
    if (hasRejectedProfile(event.getPlayer())) {
      event.setResult(LoginEvent.ComponentResult.denied(this.errorOccurred));
    } else if (this.launcher.handles(event.getPlayer()) && !this.launcher.authenticated(event.getPlayer())) {
      event.setResult(LoginEvent.ComponentResult.denied(LauncherLogin.DENIED));
    }
  }

  @Subscribe
  public void onShutdown(ProxyShutdownEvent event) {
    this.plugin.getLauncherSessions().close();
  }

  static {
    try {
      DELEGATE_FIELD = MethodHandles.privateLookupIn(LoginInboundConnection.class, MethodHandles.lookup())
          .findGetter(LoginInboundConnection.class, "delegate", InitialInboundConnection.class);
      //LOGIN_FIELD = MethodHandles.privateLookupIn(InitialLoginSessionHandler.class, MethodHandles.lookup())
      //    .findGetter(InitialLoginSessionHandler.class, "login",ServerLoginPacket.class);
    } catch (NoSuchFieldException | IllegalAccessException e) {
      throw new ReflectionException(e);
    }
  }
}
