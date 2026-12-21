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

import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.util.GameProfile;
import com.velocitypowered.proxy.connection.client.InitialInboundConnection;
import com.velocitypowered.proxy.connection.client.LoginInboundConnection;
import io.netty.util.Attribute;
import io.netty.util.AttributeKey;
import java.net.InetSocketAddress;
import java.util.List;
import net.elytrium.limboauth.launcher.GtnhJoinStore;
import net.elytrium.limboauth.launcher.LauncherSessionService;
import net.elytrium.limboauth.launcher.LauncherSessionService.Identity;
import net.kyori.adventure.text.Component;

final class LauncherLogin {

  static final Component DENIED = Component.text("Не удалось подтвердить игровую сессию. Войдите в лаунчер RusCrafting и подключитесь снова.");
  private static final AttributeKey<Attempt> ATTEMPT = AttributeKey.valueOf("limboauth.ruscrafting.launcher");
  private static final Attempt REJECTED = new Attempt("", null);

  private final LauncherSessionService sessions;

  LauncherLogin(LauncherSessionService sessions) {
    this.sessions = sessions;
  }

  boolean preLogin(PreLoginEvent event) {
    if (!this.ownHost(event.getConnection())) {
      return false;
    }
    if (event.getResult().isForceOfflineMode() || !this.sessions.expectLauncher(event.getUsername())) {
      event.setResult(PreLoginEvent.PreLoginComponentResult.denied(DENIED));
      return true;
    }
    attribute(event.getConnection()).set(new Attempt(event.getUsername(), null));
    event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
    return true;
  }

  boolean gameProfile(GameProfileRequestEvent event) {
    InboundConnection inbound = event.getConnection();
    GameProfile profile = event.getOriginalProfile();
    List<GameProfile.Property> properties = profile.getProperties();
    List<GameProfile.Property> markers = properties.stream().filter(LauncherLogin::isMarker).toList();
    if (!this.ownHost(inbound) && markers.isEmpty()) {
      return false;
    }
    if (!markers.isEmpty()) {
      event.setGameProfile(profile.withProperties(properties.stream().filter(property -> !isMarker(property)).toList()));
    }
    Attribute<Attempt> attr = attribute(inbound);
    Attempt attempt = attr.get();
    Identity proof = markers.size() == 1 ? this.sessions.consumeProof(markers.get(0).getValue()) : null;
    if (this.ownHost(inbound) && event.isOnlineMode() && attempt != null && attempt.username().equals(profile.getName())) {
      // LimboAPI can fire a second profile event for the same channel after its login tasks.
      if (proof == null && markers.isEmpty()) {
        proof = attempt.identity();
      }
      if (proof != null && proof.username().equals(profile.getName()) && proof.uuid().equals(profile.getId())) {
        attr.set(new Attempt(attempt.username(), proof));
        return true;
      }
    }
    attr.set(REJECTED);
    if (inbound instanceof LoginInboundConnection login) {
      login.disconnect(DENIED);
    } else if (inbound instanceof InitialInboundConnection initial) {
      initial.disconnect(DENIED);
    } else if (inbound instanceof Player player) {
      player.disconnect(DENIED);
    }
    return true;
  }

  boolean handles(Player player) {
    return this.ownHost(player) || attribute(player).get() != null;
  }

  boolean authenticated(Player player) {
    Attempt attempt = attribute(player).get();
    return this.ownHost(player) && player.isOnlineMode() && attempt != null && attempt.identity() != null
        && attempt.identity().uuid().equals(player.getUniqueId()) && attempt.identity().username().equals(player.getUsername());
  }

  void reject(Player player) {
    // A later profile event must not revive a login which missed the pre-Limbo check.
    attribute(player).set(REJECTED);
    player.disconnect(DENIED);
  }

  static GtnhJoinStore.Link pendingLink(Player player) {
    Attempt attempt = attribute(player).get();
    return attempt != null && attempt.identity() != null ? attempt.identity().pendingLink() : null;
  }

  private boolean ownHost(InboundConnection connection) {
    String host = connection.getVirtualHost().map(InetSocketAddress::getHostString).orElse("");
    String expected = this.sessions.launcherHost();
    return expected.equalsIgnoreCase(host) || (expected + ".").equalsIgnoreCase(host);
  }

  private static Attribute<Attempt> attribute(InboundConnection inbound) {
    return AuthListener.getConnection(inbound).getChannel().attr(ATTEMPT);
  }

  private static boolean isMarker(GameProfile.Property property) {
    return LauncherSessionService.MARKER.equals(property.getName());
  }

  private record Attempt(String username, Identity identity) {

  }
}
