/*
 * @Author: DI JUNKUN
 * @Date: 2026-11-30
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _WAKE_ON_LAN_H_
#define _WAKE_ON_LAN_H_

#include <cstdint>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace crossdesk::wake_on_lan {

// A sleeping computer and the LAN agent (e.g. the OpenWrt plugin) that can
// wake it. The key is shared with the agent only; the signaling server relays
// requests without being able to forge them.
struct Target {
  std::string mac;
  std::string agent_id;
  std::string key;
};

// Accepts the usual notations and returns aa:bb:cc:dd:ee:ff.
std::optional<std::string> NormalizeMac(std::string_view text);
// Agents log in to the signaling server like devices and get a numeric ID.
std::optional<std::string> NormalizeAgentId(std::string_view text);
std::optional<Target> Normalize(const Target& target);

std::string Nonce();
std::string Authenticate(const Target& target, int64_t timestamp,
                         const std::string& nonce);
nlohmann::json BuildRequest(const Target& target, const std::string& request_id,
                            int64_t timestamp, const std::string& nonce);

// Per-device wake settings, kept next to the recent-connection history of the
// server they belong to.
class Store {
 public:
  bool Load(const std::filesystem::path& path);
  bool Save() const;
  std::optional<Target> Find(const std::string& remote_id) const;
  // The agent most recently saved, offered as the default for other devices.
  Target Suggested() const { return {"", last_agent_id_, last_key_}; }
  void Set(const std::string& remote_id, const Target& target);
  void Erase(const std::string& remote_id);

 private:
  std::filesystem::path path_;
  std::unordered_map<std::string, Target> targets_;
  std::string last_agent_id_;
  std::string last_key_;
};

}  // namespace crossdesk::wake_on_lan

#endif
