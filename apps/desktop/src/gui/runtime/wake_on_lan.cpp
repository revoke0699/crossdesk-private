#include "runtime/wake_on_lan.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <array>
#include <cctype>
#include <stdexcept>

#include "private_file.h"
#include "rd_log.h"

namespace crossdesk::wake_on_lan {
namespace {
std::string Hex(const unsigned char* data, size_t size) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string text;
  text.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    text.push_back(digits[data[i] >> 4]);
    text.push_back(digits[data[i] & 15]);
  }
  return text;
}
}  // namespace

std::optional<std::string> NormalizeMac(std::string_view text) {
  std::string digits;
  for (const unsigned char c : text) {
    if (std::isxdigit(c)) {
      digits.push_back(static_cast<char>(std::tolower(c)));
    } else if (c != ':' && c != '-' && c != '.' && !std::isspace(c)) {
      return std::nullopt;
    }
  }
  if (digits.size() != 12) return std::nullopt;
  std::string mac;
  for (size_t i = 0; i < digits.size(); i += 2) {
    if (i) mac.push_back(':');
    mac.append(digits, i, 2);
  }
  return mac;
}

std::optional<std::string> NormalizeAgentId(std::string_view text) {
  std::string id;
  for (const unsigned char c : text) {
    if (std::isdigit(c)) {
      id.push_back(static_cast<char>(c));
    } else if (!std::isspace(c)) {
      return std::nullopt;
    }
  }
  if (id.empty() || id.size() > 32) return std::nullopt;
  return id;
}

std::optional<Target> Normalize(const Target& target) {
  const auto mac = NormalizeMac(target.mac);
  const auto agent_id = NormalizeAgentId(target.agent_id);
  if (!mac || !agent_id || target.key.empty() || target.key.size() > 256)
    return std::nullopt;
  return Target{*mac, *agent_id, target.key};
}

std::string Nonce() {
  std::array<unsigned char, 16> bytes{};
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
    throw std::runtime_error("random source unavailable");
  return Hex(bytes.data(), bytes.size());
}

std::string Authenticate(const Target& target, int64_t timestamp,
                         const std::string& nonce) {
  const std::string text = "crossdesk.wol.v1\n" + target.agent_id + "\n" +
                           target.mac + "\n" + std::to_string(timestamp) +
                           "\n" + nonce;
  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int size = 0;
  if (!HMAC(EVP_sha256(), target.key.data(), static_cast<int>(target.key.size()),
            reinterpret_cast<const unsigned char*>(text.data()), text.size(),
            digest.data(), &size))
    throw std::runtime_error("HMAC failed");
  return Hex(digest.data(), size);
}

nlohmann::json BuildRequest(const Target& target, const std::string& request_id,
                            int64_t timestamp, const std::string& nonce) {
  return {{"type", "wol_wake"},        {"request_id", request_id},
          {"agent_id", target.agent_id}, {"mac", target.mac},
          {"ts", timestamp},           {"nonce", nonce},
          {"auth", Authenticate(target, timestamp, nonce)}};
}

bool Store::Load(const std::filesystem::path& path) {
  path_ = path;
  targets_.clear();
  last_agent_id_.clear();
  last_key_.clear();
  std::error_code error;
  if (!std::filesystem::exists(path, error)) return !error;
  try {
    const auto document = nlohmann::json::parse(private_file::Read(path));
    for (const auto& [remote_id, entry] : document.at("devices").items()) {
      const auto target = Normalize({entry.value("mac", ""), entry.value("agent_id", ""),
                                     entry.value("key", "")});
      if (!remote_id.empty() && target) targets_[remote_id] = *target;
    }
    if (const auto agent = document.find("last_agent");
        agent != document.end() && agent->is_object()) {
      last_agent_id_ = NormalizeAgentId(agent->value("agent_id", "")).value_or("");
      if (!last_agent_id_.empty()) last_key_ = agent->value("key", "");
    }
  } catch (const std::exception& e) {
    LOG_WARN("Load Wake-on-LAN settings failed: {}", e.what());
    return false;
  }
  return true;
}

bool Store::Save() const {
  if (path_.empty()) return false;
  nlohmann::json devices = nlohmann::json::object();
  for (const auto& [remote_id, target] : targets_) {
    devices[remote_id] = {{"mac", target.mac}, {"agent_id", target.agent_id},
                          {"key", target.key}};
  }
  nlohmann::json document{{"version", 1}, {"devices", std::move(devices)}};
  if (!last_agent_id_.empty())
    document["last_agent"] = {{"agent_id", last_agent_id_}, {"key", last_key_}};
  try {
    private_file::Write(path_, document.dump(2));
  } catch (const std::exception& e) {
    LOG_ERROR("Save Wake-on-LAN settings failed: {}", e.what());
    return false;
  }
  return true;
}

std::optional<Target> Store::Find(const std::string& remote_id) const {
  const auto target = targets_.find(remote_id);
  if (target == targets_.end()) return std::nullopt;
  return target->second;
}

void Store::Set(const std::string& remote_id, const Target& target) {
  if (remote_id.empty()) return;
  targets_[remote_id] = target;
  last_agent_id_ = target.agent_id;
  last_key_ = target.key;
}

void Store::Erase(const std::string& remote_id) { targets_.erase(remote_id); }

}  // namespace crossdesk::wake_on_lan
