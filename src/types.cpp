#include "types.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>

namespace DPI {

bool parseIPv4(const std::string& ip, uint32_t& out) {
    if (ip.empty()) return false;

    uint32_t result = 0;
    int octet = 0;
    int digits = 0;
    int octet_index = 0;

    for (char c : ip) {
        if (c == '.') {
            if (digits == 0 || octet_index >= 3) return false;
            result |= (static_cast<uint32_t>(octet) << (octet_index * 8));
            octet_index++;
            octet = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            octet = octet * 10 + (c - '0');
            digits++;
            if (digits > 3 || octet > 255) return false;
        } else {
            return false;
        }
    }

    if (digits == 0 || octet_index != 3) return false;
    result |= (static_cast<uint32_t>(octet) << 24);
    out = result;
    return true;
}

std::string ipv4ToString(uint32_t ip) {
    std::ostringstream ss;
    ss << ((ip >> 0) & 0xFF) << "."
       << ((ip >> 8) & 0xFF) << "."
       << ((ip >> 16) & 0xFF) << "."
       << ((ip >> 24) & 0xFF);
    return ss.str();
}

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    ss << ipv4ToString(src_ip) << ":" << src_port
       << " -> "
       << ipv4ToString(dst_ip) << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

// Map SNI/domain to application type
AppType sniToAppType(const std::string& sni) {
    if (sni.empty()) return AppType::UNKNOWN;
    
    // Convert to lowercase for matching
    std::string lower_sni = sni;
    std::transform(lower_sni.begin(), lower_sni.end(), lower_sni.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    
    // Helper for exact domain or subdomain match (e.g. "x.com" shouldn't match "netflix.com")
    auto matchesDomain = [&lower_sni](const std::string& domain) {
        if (lower_sni == domain) return true;
        if (lower_sni.size() > domain.size() + 1 &&
            lower_sni.compare(lower_sni.size() - domain.size() - 1, domain.size() + 1, "." + domain) == 0) {
            return true;
        }
        return false;
    };

    // Check for known patterns
    // YouTube (check before Google since yt3.ggpht / googlevideo contain Google substrings)
    if (lower_sni.find("youtube") != std::string::npos ||
        lower_sni.find("ytimg") != std::string::npos ||
        matchesDomain("youtu.be") ||
        lower_sni.find("yt3.ggpht") != std::string::npos ||
        lower_sni.find("googlevideo") != std::string::npos) {
        return AppType::YOUTUBE;
    }

    // Google
    if (lower_sni.find("google") != std::string::npos ||
        lower_sni.find("gstatic") != std::string::npos ||
        lower_sni.find("googleapis") != std::string::npos ||
        lower_sni.find("ggpht") != std::string::npos ||
        lower_sni.find("gvt1") != std::string::npos) {
        return AppType::GOOGLE;
    }
    
    // Facebook/Meta
    if (lower_sni.find("facebook") != std::string::npos ||
        lower_sni.find("fbcdn") != std::string::npos ||
        matchesDomain("fb.com") ||
        lower_sni.find("fbsbx") != std::string::npos ||
        matchesDomain("meta.com")) {
        return AppType::FACEBOOK;
    }
    
    // Instagram (owned by Meta)
    if (lower_sni.find("instagram") != std::string::npos ||
        lower_sni.find("cdninstagram") != std::string::npos) {
        return AppType::INSTAGRAM;
    }
    
    // WhatsApp (owned by Meta)
    if (lower_sni.find("whatsapp") != std::string::npos ||
        matchesDomain("wa.me")) {
        return AppType::WHATSAPP;
    }
    
    // Twitter/X
    if (lower_sni.find("twitter") != std::string::npos ||
        lower_sni.find("twimg") != std::string::npos ||
        matchesDomain("x.com") ||
        matchesDomain("t.co")) {
        return AppType::TWITTER;
    }
    
    // Netflix
    if (lower_sni.find("netflix") != std::string::npos ||
        lower_sni.find("nflxvideo") != std::string::npos ||
        lower_sni.find("nflximg") != std::string::npos) {
        return AppType::NETFLIX;
    }
    
    // Amazon
    if (lower_sni.find("amazon") != std::string::npos ||
        lower_sni.find("amazonaws") != std::string::npos ||
        lower_sni.find("cloudfront") != std::string::npos ||
        matchesDomain("aws.amazon.com")) {
        return AppType::AMAZON;
    }
    
    // Microsoft
    if (lower_sni.find("microsoft") != std::string::npos ||
        matchesDomain("msn.com") ||
        lower_sni.find("office") != std::string::npos ||
        lower_sni.find("azure") != std::string::npos ||
        matchesDomain("live.com") ||
        lower_sni.find("outlook") != std::string::npos ||
        matchesDomain("bing.com")) {
        return AppType::MICROSOFT;
    }
    
    // Apple
    if (lower_sni.find("apple") != std::string::npos ||
        lower_sni.find("icloud") != std::string::npos ||
        lower_sni.find("mzstatic") != std::string::npos ||
        lower_sni.find("itunes") != std::string::npos) {
        return AppType::APPLE;
    }
    
    // Telegram
    if (lower_sni.find("telegram") != std::string::npos ||
        matchesDomain("t.me")) {
        return AppType::TELEGRAM;
    }
    
    // TikTok
    if (lower_sni.find("tiktok") != std::string::npos ||
        lower_sni.find("tiktokcdn") != std::string::npos ||
        lower_sni.find("musical.ly") != std::string::npos ||
        lower_sni.find("bytedance") != std::string::npos) {
        return AppType::TIKTOK;
    }
    
    // Spotify
    if (lower_sni.find("spotify") != std::string::npos ||
        matchesDomain("scdn.co")) {
        return AppType::SPOTIFY;
    }
    
    // Zoom
    if (lower_sni.find("zoom") != std::string::npos) {
        return AppType::ZOOM;
    }
    
    // Discord
    if (lower_sni.find("discord") != std::string::npos ||
        lower_sni.find("discordapp") != std::string::npos) {
        return AppType::DISCORD;
    }
    
    // GitHub
    if (lower_sni.find("github") != std::string::npos ||
        lower_sni.find("githubusercontent") != std::string::npos) {
        return AppType::GITHUB;
    }
    
    // Cloudflare
    if (lower_sni.find("cloudflare") != std::string::npos ||
        lower_sni.find("cf-") != std::string::npos) {
        return AppType::CLOUDFLARE;
    }
    
    // If SNI is present but not recognized, still mark as TLS/HTTPS
    return AppType::HTTPS;
}

} // namespace DPI
