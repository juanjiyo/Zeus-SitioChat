/*
 * SpamServ para ZeusiRCd: motor antispam por canal. Ver include/spamserv.h (portado de SpamServ de x3, GPL v3).
 *
 * Este fichero lo ejecutan los hilos de las conexiones (privmsg, notice, join, part) y el bucle principal (Tick).
 * El estado vive en memoria bajo un unico cerrojo; las consultas a la base de datos, los envios y los castigos
 * se hacen siempre FUERA de ese cerrojo.
 */
#include "spamserv.h"
#include "ZeusiRCd.h"
#include "Config.h"
#include "Server.h"
#include "Utils.h"
#include "db.h"
#include "debugserv.h"
#include "services.h"
#include "oper.h"

#include <algorithm>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <cstring>
#include <cstdlib>

namespace SpamServ {

namespace {

enum : unsigned { U_WARNED = 1, U_KILLED = 2, U_ADV_WARNED = 4, U_BAD_WARNED = 8, U_CAPS_WARNED = 16 };

struct SpamNode { unsigned long crc = 0; unsigned count = 0; };
struct Acc { int level = 0; bool trusted = false; time_t ts = 0; };
struct UState {
	unsigned flags = 0;
	int warn = 0;
	time_t decay = 0, lastadv = 0, lastbad = 0, lastcaps = 0, seen = 0;
	std::map<std::string, SpamNode> spam;                  // por canal
	std::map<std::string, std::deque<time_t> > flood;      // por canal
	std::map<std::string, std::deque<time_t> > joinflood;  // por canal
	std::map<std::string, Acc> acc;                        // por canal: nivel de acceso y confianza (cache de 10 s)
};

std::mutex g_mtx;
std::map<std::string, ChanCfg> g_cache;          // canal (minusculas) -> configuracion
std::map<std::string, time_t> g_neg;             // canal sin SpamServ: cuando se comprobo
std::map<std::string, UState> g_users;           // nick (minusculas)
std::map<std::string, std::pair<int, time_t> > g_killed;   // host -> nivel de aviso y hora del kill

const int CACHE_TTL = 10;     // segundos que se fia este servidor de lo leido de la base de datos
const int ACC_TTL = 10;

std::string lc(std::string s) { std::transform(s.begin(), s.end(), s.begin(), ::tolower); return s; }

YAML::Node Opts() { return config["antispam"]; }

int OptInt(const char *k, int def) {
	YAML::Node n = Opts();
	if (!n || !n.IsMap() || !n[k]) return def;
	return n[k].as<int>(def);
}
std::string OptStr(const char *k) {
	YAML::Node n = Opts();
	if (!n || !n.IsMap() || !n[k]) return "";
	return n[k].as<std::string>("");
}
bool OptBool(const char *k, bool def) {
	YAML::Node n = Opts();
	if (!n || !n.IsMap() || !n[k]) return def;
	return n[k].as<bool>(def);
}

unsigned long crc_table[256];
bool crc_ready = false;
unsigned long Crc32(const std::string &text) {
	if (!crc_ready) {
		for (unsigned long i = 0; i < 256; i++) {
			unsigned long c = i;
			for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320UL ^ (c >> 1) : c >> 1;
			crc_table[i] = c;
		}
		crc_ready = true;
	}
	unsigned long crc = 0xFFFFFFFFUL;
	for (unsigned char ch : text) crc = (crc >> 8) ^ crc_table[(crc ^ ch) & 0xFF];
	return crc ^ 0xFFFFFFFFUL;
}

// Quita colores y formato de mIRC
std::string StripCodes(const std::string &t) {
	std::string o;
	for (size_t i = 0; i < t.size(); i++) {
		unsigned char ch = t[i];
		if (ch == 2 || ch == 15 || ch == 22 || ch == 29 || ch == 31) continue;
		if (ch == 3) {
			int d = 0;
			while (i + 1 < t.size() && d < 2 && isdigit((unsigned char) t[i + 1])) { i++; d++; }
			if (d > 0 && i + 2 < t.size() && t[i + 1] == ',' && isdigit((unsigned char) t[i + 2])) {
				i += 2; d = 1;
				while (i + 1 < t.size() && d < 2 && isdigit((unsigned char) t[i + 1])) { i++; d++; }
			}
			continue;
		}
		o.push_back(t[i]);
	}
	return o;
}

// El texto tal como lo envia el cliente: quita el ':' inicial y el envoltorio de /me
std::string CleanText(std::string t) {
	if (!t.empty() && t[0] == ':') t.erase(0, 1);
	if (t.size() > 8 && t[0] == '\001' && t.compare(1, 7, "ACTION ") == 0) {
		t.erase(0, 8);
		if (!t.empty() && t.back() == '\001') t.pop_back();
	}
	return t;
}

bool HasWord(const std::string &lower, const std::vector<std::string> &list) {
	for (const auto &w : list)
		if (!w.empty() && lower.find(w) != std::string::npos) return true;
	return false;
}

// Mayusculas: al menos capsmin letras en mayuscula y al menos capspercent por ciento de la linea
bool CapsHit(const std::string &text, const ChanCfg &cfg) {
	const int len = (int) text.size();
	if (len < cfg.capsmin) return false;
	int up = 0;
	for (unsigned char ch : text) if (isupper(ch)) up++;
	return up >= cfg.capsmin && up * 100 / len >= cfg.capspercent;
}

// Publicidad: www. http: ftp. ftp: y #canal (si adv_chan_must_exist, solo si ese canal existe)
bool AdvHit(const std::string &lower) {
	const bool existe = OptBool("adv_chan_must_exist", true);
	for (size_t i = 0; i < lower.size(); i++) {
		if (lower[i] == '#') {
			if (!existe) return true;
			size_t j = i;
			while (j < lower.size() && lower[j] != ' ') j++;
			if (Channel::FindChannel(lower.substr(i, j - i))) return true;
			i = j;
		} else if (lower.compare(i, 4, "www.") == 0 || lower.compare(i, 5, "http:") == 0 ||
		           lower.compare(i, 4, "ftp.") == 0 || lower.compare(i, 4, "ftp:") == 0)
			return true;
	}
	return false;
}

std::string Num(long long n) { return std::to_string(n); }

bool Exec(const std::string &sql) { return ChanServ::ExecDB(sql); }

bool GoodChan(const std::string &c) {
	return !c.empty() && c[0] == '#' && c.size() < 64 && c.find_first_of("\"'\\ \r\n\t,;") == std::string::npos;
}

// Nivel de acceso y confianza de un usuario en un canal, con cache de 10 s. Siempre fuera del cerrojo.
Acc UserAcc(User *user, const std::string &ckey, const std::string &channel) {
	const std::string nk = lc(user->mNickName);
	{
		std::lock_guard<std::mutex> g(g_mtx);
		auto u = g_users.find(nk);
		if (u != g_users.end()) {
			auto a = u->second.acc.find(ckey);
			if (a != u->second.acc.end() && time(0) - a->second.ts < ACC_TTL) return a->second;
		}
	}
	Acc a;
	a.ts = time(0);
	a.level = ChanServ::UserAccess(user, channel);
	a.trusted = user->getMode('r') == true && IsTrusted(user->mNickName, channel);
	{
		std::lock_guard<std::mutex> g(g_mtx);
		g_users[nk].acc[ckey] = a;
	}
	return a;
}

// Usuarios que SpamServ nunca toca: IRCops, bots oficiales (+B), bots +K y nicks protegidos (+k, +q)
bool ExemptUser(User *u) {
	return u->getMode('o') == true || u->getMode('B') == true || u->getMode('K') == true ||
	       u->getMode('k') == true || u->getMode('q') == true;
}

// ---- Castigos ----
// 1 expulsar | 2 expulsar y banear | 3 ban corto | 4 ban largo | 5 kill | 6 GLINE temporal
int Severity(char r, unsigned userflags) {
	switch (r) {
		case 'k': return 1;
		case 'b': return 2;
		case 's': return 3;
		case 'l': return 4;
		case 'd': return (userflags & U_KILLED) ? 6 : 5;
	}
	return 3;
}

void DoKick(User *user, Channel *chan, const std::string &reason) {
	const std::string svc = Svc();
	const std::string nick = user->mNickName;
	user->kick(svc, nick, reason, chan);
	Server::Send("SKICK " + svc + " " + chan->name + " " + nick + " " + reason);
	if (chan->cparam.count('J')) {
		channel_mtx.lock();
		chan->kicked[lc(nick)] = time(0);
		channel_mtx.unlock();
	}
	DebugServ::say("SPAMSERV", DebugServ::RED + "SpamServ" + DebugServ::C + " expulsa a" + DebugServ::BLUE + " " + nick + " " + DebugServ::C + "de" + DebugServ::BLUE + " " + chan->name + DebugServ::C + ", motivo: " + reason);
}

void DoBan(User *user, Channel *chan, int secs, const std::string &reason) {
	const std::string svc = Svc();
	const std::string host = Watch::Host(user);
	const std::string mask = "*!*@" + host;
	if (chan->IsBan(lc(mask)) == false && chan->bans.size() < config["maxbans"].as<unsigned int>()) {
		chan->setBan(mask, SvcNick(), secs);
		chan->broadcast(":" + svc + " MODE " + chan->name + " +b " + mask);
		Server::Send("SSBAN " + svc + " " + chan->name + " " + mask + " " + std::to_string(secs));
	}
	DebugServ::say("SPAMSERV", DebugServ::RED + "SpamServ" + DebugServ::C + " banea a" + DebugServ::BLUE + " " + user->mNickName + " " + DebugServ::C + "en" + DebugServ::BLUE + " " + chan->name + DebugServ::C + ", motivo: " + reason);
	DoKick(user, chan, reason);
}

// Usuario nuevo para SpamServ (primer join o primer mensaje): si su host venia de un kill reciente, hereda el nivel de aviso
// y queda marcado, de modo que la reaccion "kill" pase a TGLINE. Se llama con g_mtx cogido, desde OnJoin y OnChannelMessage:
// el primero que lo vea es el que debe heredar, porque OnJoin crea el estado antes del primer mensaje.
static void Touch(UState &st, User *user, time_t now) {
	if (st.seen == 0) {
		auto k = g_killed.find(user->mHost);
		if (k != g_killed.end() && now - k->second.second < KILL_EXPIRE) {
			st.flags |= U_KILLED;
			st.warn = k->second.first;
			g_killed.erase(k);
		}
		st.decay = now;
	}
	st.seen = now;
}

void Remember(User *user, int warn) {
	std::lock_guard<std::mutex> g(g_mtx);
	g_killed[user->mHost] = std::make_pair(warn > KILL_WARNLEVEL ? warn - KILL_WARNLEVEL : 0, time(0));
}

void DoKill(User *user, Channel *chan, int warn, const std::string &reason) {
	const std::string nick = user->mNickName;
	Remember(user, warn);
	user->deliver(":" + Svc() + " NOTICE " + nick + " :" + reason);
	DebugServ::say("SPAMSERV", DebugServ::RED + "SpamServ" + DebugServ::C + " desconecta (KILL) a" + DebugServ::BLUE + " " + nick + DebugServ::C + ", ultima infraccion en " + chan->name);
	Oper oper;
	oper.GlobOPs(Utils::make_string("", "The nick %s has been KILLed by %s.", nick.c_str(), SvcNick().c_str()));
	user->Exit(true);
}

void DoGline(User *user, Channel *chan, int warn, const std::string &reason) {
	const std::string host = user->mHost;
	const std::string nick = user->mNickName;
	Remember(user, warn);
	if (host.empty() || host == "undefined" || DB::EscapeChar(host) == true || host.find('\\') != std::string::npos || DB::EscapeChar(reason) == true) {
		DoKill(user, chan, warn, reason);
		return;
	}
	Exec("DELETE FROM TGLINE WHERE IP='" + host + "';");
	Exec("INSERT INTO TGLINE VALUES ('" + host + "', '" + reason + "', '" + SvcNick() + "', " + Num(time(0)) + ", " + Num(GlineDuration()) + ");");
	Oper oper;
	oper.GlobOPs("Se ha insertado el TGLINE a la IP " + host + " por " + SvcNick() + ". Motivo: " + reason);
	DebugServ::say("SPAMSERV", DebugServ::RED + "SpamServ" + DebugServ::C + " pone TGLINE a" + DebugServ::BLUE + " " + nick + DebugServ::C + ", host " + host + ", ultima infraccion en " + chan->name);
	user->deliver(":" + Svc() + " NOTICE " + nick + " :" + reason);
	std::vector<User *> victims;
	for (auto &par : Users)
		if (par.second != nullptr && par.second != user && par.second->mHost == host)
			victims.push_back(par.second);
	for (User *v : victims) {
		if (v->is_local == true)
			v->Exit(true);
		else {
			const std::string n = v->mNickName;
			v->QUIT();
			Server::Send("SKILL " + n);
		}
	}
	user->Exit(true);
}

void Apply(User *user, Channel *chan, int sev, int warn, const std::string &reason) {
	switch (sev) {
		case 1: DoKick(user, chan, reason); break;
		case 2: DoBan(user, chan, 0, reason); break;
		case 3: DoBan(user, chan, ShortBanDuration(), reason); break;
		case 4: DoBan(user, chan, LongBanDuration(), reason); break;
		case 5: DoKill(user, chan, warn, reason); break;
		case 6: DoGline(user, chan, warn, reason); break;
	}
}

struct Notice { std::string kind; std::string what; };

} // namespace

// ---------------------------------------------------------------------------------------------

std::string Svc() {
	YAML::Node n = config["spamserv"];
	if (n.IsDefined() && n.IsScalar()) return n.as<std::string>();
	return "SpamServ!services@" + config["serverName"].as<std::string>();
}
std::string SvcNick() { const std::string s = Svc(); return s.substr(0, s.find('!')); }
bool Enabled() { YAML::Node n = config["spamserv"]; return n.IsDefined() && n.IsScalar(); }

int ShortBanDuration() { return std::max(60, OptInt("short_ban_duration", 900)); }
int LongBanDuration() { return std::max(60, OptInt("long_ban_duration", 3600)); }
int GlineDuration() { return std::max(60, OptInt("gline_duration", 3600)); }

std::string Warning(const std::string &lang, const char *what) {
	const std::string w = Utils::make_string(lang, what);
	const std::string rules = OptStr("network_rules");
	if (rules.empty()) return Utils::make_string(lang, "%s is against the network rules", w.c_str());
	return Utils::make_string(lang, "%s is against the network rules. Read the network rules at %s", w.c_str(), rules.c_str());
}
static std::string FinalWarning(const std::string &lang) {
	const std::string rules = OptStr("network_rules");
	if (rules.empty()) return Utils::make_string(lang, "You are violating the network rules");
	return Utils::make_string(lang, "You are violating the network rules. Read the network rules at %s", rules.c_str());
}

std::vector<std::string> GlobalWords(const std::string &kind) {
	std::vector<std::string> out;
	YAML::Node n = Opts();
	const char *k = kind == "bad" ? "global_badwords" : "global_exceptions";
	if (n && n.IsMap() && n[k] && n[k].IsSequence())
		for (auto w : n[k]) out.push_back(lc(w.as<std::string>("")));
	return out;
}

// ---------------------------------------------------------------------------------------------
// Base de datos

bool SafeText(const std::string &t) {
	if (t.empty() || t.size() > 200) return false;
	for (unsigned char ch : t)
		if (ch < 32 || ch == '"' || ch == '\'' || ch == '\\') return false;
	return true;
}

static ChanCfg FromRow(const std::string &channel, const std::vector<std::string> &r) {
	ChanCfg c;
	c.name = channel;
	if (r.size() < 14) return c;
	c.flags = (unsigned) atoi(r[0].c_str());
	c.info = r[1].size() == 5 ? r[1] : std::string("blsss");
	c.exceptlevel = atoi(r[2].c_str());
	c.exceptspamlevel = atoi(r[3].c_str());
	c.exceptadvlevel = atoi(r[4].c_str());
	c.exceptbadwordlevel = atoi(r[5].c_str());
	c.exceptcapslevel = atoi(r[6].c_str());
	c.exceptfloodlevel = atoi(r[7].c_str());
	c.capsmin = atoi(r[8].c_str());
	c.capspercent = atoi(r[9].c_str());
	c.suspend_expiry = (time_t) atoll(r[10].c_str());
	c.registered = (time_t) atoll(r[11].c_str());
	c.registered_by = r[12];
	return c;
}

static bool LoadChan(const std::string &channel, ChanCfg &out) {
	if (!GoodChan(channel)) return false;
	auto rows = DB::SQLiteReturnVectorVector("SELECT FLAGS, INFO, EXC, EXCSPAM, EXCADV, EXCBAD, EXCCAPS, EXCFLOOD, CAPSMIN, CAPSPCT, SUSPEND, REGISTERED, REGBY, CANAL FROM SPAMSERV WHERE CANAL='" + channel + "';");
	if (rows.empty()) return false;
	out = FromRow(rows[0].size() > 13 ? rows[0][13] : channel, rows[0]);
	auto w = DB::SQLiteReturnVectorVector("SELECT TIPO, PALABRA FROM SPAMWORDS WHERE CANAL='" + channel + "';");
	for (auto &p : w) {
		if (p.size() < 2) continue;
		(p[0] == "bad" ? out.badwords : out.exceptions).push_back(lc(p[1]));
	}
	out.loaded = time(0);
	return true;
}

bool GetChan(const std::string &channel, ChanCfg &out) {
	const std::string key = lc(channel);
	const time_t now = time(0);
	{
		std::lock_guard<std::mutex> g(g_mtx);
		auto c = g_cache.find(key);
		if (c != g_cache.end() && now - c->second.loaded < CACHE_TTL) { out = c->second; return true; }
		auto n = g_neg.find(key);
		if (n != g_neg.end() && now - n->second < CACHE_TTL) return false;
	}
	ChanCfg cfg;
	const bool ok = LoadChan(channel, cfg);
	std::lock_guard<std::mutex> g(g_mtx);
	if (ok) { g_cache[key] = cfg; g_neg.erase(key); out = cfg; return true; }
	g_cache.erase(key);
	g_neg[key] = now;
	return false;
}

static void Forget(const std::string &channel) {
	const std::string key = lc(channel);
	std::lock_guard<std::mutex> g(g_mtx);
	g_cache.erase(key);
	g_neg.erase(key);
	for (auto &u : g_users) { u.second.acc.erase(key); u.second.spam.erase(key); u.second.flood.erase(key); u.second.joinflood.erase(key); }
}

bool IsRegistered(const std::string &channel) { ChanCfg c; return GetChan(channel, c); }

bool Save(const ChanCfg &c) {
	if (!GoodChan(c.name) || c.info.size() != 5) return false;
	const bool ok = Exec("UPDATE SPAMSERV SET FLAGS=" + Num(c.flags) + ", INFO='" + c.info + "', EXC=" + Num(c.exceptlevel) + ", EXCSPAM=" + Num(c.exceptspamlevel) +
		", EXCADV=" + Num(c.exceptadvlevel) + ", EXCBAD=" + Num(c.exceptbadwordlevel) + ", EXCCAPS=" + Num(c.exceptcapslevel) + ", EXCFLOOD=" + Num(c.exceptfloodlevel) +
		", CAPSMIN=" + Num(c.capsmin) + ", CAPSPCT=" + Num(c.capspercent) + ", SUSPEND=" + Num(c.suspend_expiry) + " WHERE CANAL='" + c.name + "';");
	Forget(c.name);
	return ok;
}

bool Register(const std::string &channel, const std::string &by) {
	if (!GoodChan(channel) || DB::EscapeChar(by) == true || IsRegistered(channel)) return false;
	ChanCfg d;
	const bool ok = Exec("INSERT INTO SPAMSERV (CANAL, FLAGS, INFO, EXC, EXCSPAM, EXCADV, EXCBAD, EXCCAPS, EXCFLOOD, CAPSMIN, CAPSPCT, SUSPEND, REGISTERED, REGBY) VALUES ('" + channel + "', " + Num(d.flags) +
		", '" + d.info + "', " + Num(d.exceptlevel) + ", " + Num(d.exceptspamlevel) + ", " + Num(d.exceptadvlevel) + ", " + Num(d.exceptbadwordlevel) + ", " + Num(d.exceptcapslevel) +
		", " + Num(d.exceptfloodlevel) + ", " + Num(d.capsmin) + ", " + Num(d.capspercent) + ", 0, " + Num(time(0)) + ", '" + by + "');");
	Forget(channel);
	return ok;
}

bool Unregister(const std::string &channel) {
	if (!GoodChan(channel)) return false;
	const bool ok = Exec("DELETE FROM SPAMSERV WHERE CANAL='" + channel + "';");
	Exec("DELETE FROM SPAMWORDS WHERE CANAL='" + channel + "';");
	Exec("DELETE FROM SPAMTRUST WHERE CANAL='" + channel + "';");
	Forget(channel);
	return ok;
}

bool SetSuspend(const std::string &channel, time_t expiry) {
	ChanCfg c;
	if (!GetChan(channel, c)) return false;
	c.suspend_expiry = expiry;
	return Save(c);
}

std::vector<std::string> RegisteredChannels() {
	return DB::SQLiteReturnVector("SELECT CANAL FROM SPAMSERV ORDER BY CANAL;");
}

bool AddWord(const std::string &channel, const std::string &kind, const std::string &word) {
	if (!GoodChan(channel) || (kind != "bad" && kind != "exc") || !SafeText(word)) return false;
	const std::string w = lc(word);
	if (!DB::SQLiteReturnString("SELECT PALABRA FROM SPAMWORDS WHERE CANAL='" + channel + "' AND TIPO='" + kind + "' AND PALABRA='" + w + "';").empty()) return false;
	const bool ok = Exec("INSERT INTO SPAMWORDS (CANAL, TIPO, PALABRA) VALUES ('" + channel + "', '" + kind + "', '" + w + "');");
	Forget(channel);
	return ok;
}

bool DelWord(const std::string &channel, const std::string &kind, const std::string &word) {
	if (!GoodChan(channel) || (kind != "bad" && kind != "exc") || !SafeText(word)) return false;
	const std::string w = lc(word);
	if (DB::SQLiteReturnString("SELECT PALABRA FROM SPAMWORDS WHERE CANAL='" + channel + "' AND TIPO='" + kind + "' AND PALABRA='" + w + "';").empty()) return false;
	const bool ok = Exec("DELETE FROM SPAMWORDS WHERE CANAL='" + channel + "' AND TIPO='" + kind + "' AND PALABRA='" + w + "';");
	Forget(channel);
	return ok;
}

static bool GoodTrustChan(const std::string &c) { return c == "global" || GoodChan(c); }

bool AddTrust(const std::string &account, const std::string &channel, const std::string &issuer) {
	if (!GoodTrustChan(channel) || DB::EscapeChar(account) == true || account.empty() || DB::EscapeChar(issuer) == true) return false;
	if (IsTrusted(account, channel) && (channel == "global" || !DB::SQLiteReturnString("SELECT CUENTA FROM SPAMTRUST WHERE CANAL='" + channel + "' AND CUENTA='" + account + "';").empty())) return false;
	const bool ok = Exec("INSERT INTO SPAMTRUST (CUENTA, CANAL, ISSUER, FECHA) VALUES ('" + account + "', '" + channel + "', '" + issuer + "', " + Num(time(0)) + ");");
	std::lock_guard<std::mutex> g(g_mtx);
	for (auto &u : g_users) u.second.acc.clear();
	return ok;
}

bool DelTrust(const std::string &account, const std::string &channel) {
	if (!GoodTrustChan(channel) || DB::EscapeChar(account) == true || account.empty()) return false;
	if (DB::SQLiteReturnString("SELECT CUENTA FROM SPAMTRUST WHERE CANAL='" + channel + "' AND CUENTA='" + account + "';").empty()) return false;
	const bool ok = Exec("DELETE FROM SPAMTRUST WHERE CANAL='" + channel + "' AND CUENTA='" + account + "';");
	std::lock_guard<std::mutex> g(g_mtx);
	for (auto &u : g_users) u.second.acc.clear();
	return ok;
}

std::vector<Trust> ListTrust(const std::string &channel) {
	std::vector<Trust> out;
	if (!GoodTrustChan(channel)) return out;
	for (auto &r : DB::SQLiteReturnVectorVector("SELECT CUENTA, CANAL, ISSUER, FECHA FROM SPAMTRUST WHERE CANAL='" + channel + "' ORDER BY CUENTA;")) {
		if (r.size() < 4) continue;
		Trust t;
		t.account = r[0]; t.channel = r[1]; t.issuer = r[2]; t.issued = (time_t) atoll(r[3].c_str());
		out.push_back(t);
	}
	return out;
}

// Una cuenta de confianza vale en un canal concreto o en toda la red ("global")
bool IsTrusted(const std::string &account, const std::string &channel) {
	if (DB::EscapeChar(account) == true || account.empty()) return false;
	std::string sql = "SELECT CUENTA FROM SPAMTRUST WHERE CUENTA='" + account + "' AND (CANAL='global'";
	if (GoodChan(channel)) sql += " OR CANAL='" + channel + "'";
	sql += ");";
	return !DB::SQLiteReturnString(sql).empty();
}

Stats GetStats() {
	Stats s;
	std::lock_guard<std::mutex> g(g_mtx);
	s.users = g_users.size();
	s.killed = g_killed.size();
	s.channels = g_cache.size();
	return s;
}

// ---------------------------------------------------------------------------------------------
// Deteccion

void OnChannelMessage(User *user, Channel *chan, const std::string &raw) {
	if (!Enabled() || user == nullptr || chan == nullptr || ExemptUser(user)) return;
	ChanCfg cfg;
	if (!GetChan(chan->name, cfg)) return;
	const time_t now = time(0);
	if (cfg.suspend_expiry < 0 || cfg.suspend_expiry > now) return;
	if (!(cfg.flags & (CHAN_SPAMSCAN | CHAN_CHANFLOODSCAN | CHAN_ADV_SCAN | CHAN_BADWORDSCAN | CHAN_CAPSSCAN))) return;

	std::string text = CleanText(raw);
	if (OptBool("strip_mirc_codes", true)) text = StripCodes(text);
	if (text.empty()) return;
	std::string lower = lc(text);
	const std::string ckey = lc(chan->name);
	const std::string nk = lc(user->mNickName);

	// Primero lo barato (sin base de datos): que detecciones saltan
	const bool caps = (cfg.flags & CHAN_CAPSSCAN) && CapsHit(text, cfg);
	std::vector<std::string> exc, bad;
	bool badhit = false, advhit = false;
	if (cfg.flags & (CHAN_BADWORDSCAN | CHAN_ADV_SCAN)) {
		exc = cfg.exceptions;
		for (auto &w : GlobalWords("exc")) exc.push_back(w);
		if (!HasWord(lower, exc)) {
			if (cfg.flags & CHAN_BADWORDSCAN) {
				bad = cfg.badwords;
				for (auto &w : GlobalWords("bad")) bad.push_back(w);
				badhit = HasWord(lower, bad);
			}
			if (cfg.flags & CHAN_ADV_SCAN) advhit = AdvHit(lower);
		}
	}

	// Segundo: nivel de acceso y cuentas de confianza (cache de 10 s). Los IRCops y bots ya salieron arriba.
	const Acc acc = UserAcc(user, ckey, chan->name);
	if (acc.trusted || acc.level >= cfg.exceptlevel) return;

	const bool exSpam = acc.level >= cfg.exceptspamlevel, exFlood = acc.level >= cfg.exceptfloodlevel,
	           exCaps = acc.level >= cfg.exceptcapslevel, exBad = acc.level >= cfg.exceptbadwordlevel,
	           exAdv = acc.level >= cfg.exceptadvlevel;

	std::vector<Notice> notices;
	int sev = 0, violation = 0, warnAfter = 0;
	bool finalwarn = false;
	{
		std::lock_guard<std::mutex> g(g_mtx);
		UState &st = g_users[nk];
		Touch(st, user, now);
		// el nivel de aviso baja 1 punto cada 30 minutos
		if (st.warn > 0) {
			const long steps = (long) ((now - st.decay) / WARNLEVEL_STEP);
			if (steps > 0) { st.warn = std::max(0, st.warn - (int) steps); st.decay += steps * WARNLEVEL_STEP; }
		} else {
			st.decay = now;
			st.flags &= ~U_WARNED;
		}
		// los avisos previos caducan a los 15 minutos
		if (st.lastcaps && now - st.lastcaps > CAPS_EXPIRE) { st.lastcaps = 0; st.flags &= ~U_CAPS_WARNED; }
		if (st.lastbad && now - st.lastbad > BAD_EXPIRE) { st.lastbad = 0; st.flags &= ~U_BAD_WARNED; }
		if (st.lastadv && now - st.lastadv > ADV_EXPIRE) { st.lastadv = 0; st.flags &= ~U_ADV_WARNED; }

		auto warn = [&](const char *what) { if (st.warn < MAX_WARNLEVEL) notices.push_back({"warn", what}); };
		auto raise = [&](char reaction, int v) { sev = std::max(sev, Severity(reaction, st.flags)); violation = v; };

		if (caps && !exCaps) {
			if (st.flags & U_CAPS_WARNED) { raise(cfg.info[4], 5); st.warn += CAPS_WARNLEVEL; }
			else { st.flags |= U_CAPS_WARNED; st.lastcaps = now; st.warn += CAPS_WARNLEVEL; warn("Caps"); }
		}

		if ((cfg.flags & CHAN_SPAMSCAN) && !exSpam) {
			SpamNode &sn = st.spam[ckey];
			const unsigned long crc = Crc32(lower);
			if (sn.count > 0 && sn.crc == crc) {
				const unsigned limit = (unsigned) (cfg.info[0] >= 'a' && cfg.info[0] <= 'e' ? cfg.info[0] - 'a' + 2 : 3);
				sn.count++;
				if (sn.count == limit) { st.warn += SPAM_WARNLEVEL; warn("Spamming"); }
				else if (sn.count > limit) {
					raise(cfg.info[2], 1);
					st.warn += SPAM_WARNLEVEL;
					st.spam.erase(ckey);
				}
			} else { sn.crc = crc; sn.count = 1; }
		}

		if ((cfg.flags & CHAN_CHANFLOODSCAN) && !exFlood) {
			auto &d = st.flood[ckey];
			d.push_back(now);
			while (!d.empty() && now - d.front() >= FLOOD_EXPIRE) d.pop_front();
			const int n = (int) d.size();
			if (n == FLOOD_MAX_LINES - 1) { st.warn += FLOOD_WARNLEVEL; warn("Flooding the channel/network"); }
			else if (n > FLOOD_MAX_LINES) {
				raise(cfg.info[2], 2);
				st.warn += FLOOD_WARNLEVEL;
				d.clear();
			}
		}

		if (badhit && !exBad) {
			if (st.flags & U_BAD_WARNED) { raise(cfg.info[3], 4); st.warn += BAD_WARNLEVEL; }
			else { st.flags |= U_BAD_WARNED; st.lastbad = now; st.warn += BAD_WARNLEVEL; warn("Badwords"); }
		}

		if (advhit && !exAdv) {
			if (st.flags & U_ADV_WARNED) { raise(cfg.info[1], 3); st.warn += ADV_WARNLEVEL; }
			else { st.flags |= U_ADV_WARNED; st.lastadv = now; st.warn += ADV_WARNLEVEL; warn("Advertising"); }
		}

		if (!(st.flags & U_WARNED) && st.warn == MAX_WARNLEVEL) {
			st.flags |= U_WARNED;
			finalwarn = true;
		} else if (st.warn > MAX_WARNLEVEL) {
			sev = std::max(sev, Severity('d', st.flags));
			violation = 6;
		}
		warnAfter = st.warn;
	}

	// Todo lo que sigue va fuera del cerrojo
	const std::string &lang = user->mLang;
	for (auto &n : notices)
		user->deliver(":" + Svc() + " NOTICE " + user->mNickName + " :" + Warning(lang, n.what.c_str()));
	if (finalwarn) {
		const std::string t = FinalWarning(lang);
		user->deliver(":" + Svc() + " NOTICE " + user->mNickName + " :" + t);
		user->deliver(":" + Svc() + " PRIVMSG " + user->mNickName + " :" + t);
	}
	if (sev == 0 || violation == 0) return;
	const char *what = violation == 1 ? "Spamming" : violation == 2 ? "Flooding the channel/network" : violation == 3 ? "Advertising" :
	                   violation == 4 ? "Badwords" : violation == 5 ? "Caps" : "";
	const std::string reason = violation == 6 ? FinalWarning(lang) : Warning(lang, what);
	// El usuario se va (o se queda sin canal): no se vuelve a tocar tras esta llamada
	Apply(user, chan, sev, warnAfter, reason);
}

void OnJoin(User *user, Channel *chan) {
	if (!Enabled() || user == nullptr || chan == nullptr || ExemptUser(user)) return;
	ChanCfg cfg;
	if (!GetChan(chan->name, cfg) || !(cfg.flags & CHAN_JOINFLOOD)) return;
	const time_t now = time(0);
	if (cfg.suspend_expiry < 0 || cfg.suspend_expiry > now) return;
	const std::string ckey = lc(chan->name), nk = lc(user->mNickName);
	bool flood = false;
	{
		std::lock_guard<std::mutex> g(g_mtx);
		UState &st = g_users[nk];
		Touch(st, user, now);
		auto &d = st.joinflood[ckey];
		d.push_back(now);
		while (!d.empty() && now - d.front() >= JOINFLOOD_EXPIRE) d.pop_front();
		if ((int) d.size() > JOINFLOOD_MAX) { d.clear(); flood = true; }
	}
	if (!flood) return;
	const Acc acc = UserAcc(user, ckey, chan->name);
	if (acc.trusted || acc.level >= cfg.exceptlevel) return;
	DoBan(user, chan, JOINFLOOD_B_DURATION, Warning(user->mLang, "Join flooding the channel"));
}

void OnPart(User *user, Channel *chan) {
	if (user == nullptr || chan == nullptr) return;
	const std::string ckey = lc(chan->name), nk = lc(user->mNickName);
	std::lock_guard<std::mutex> g(g_mtx);
	auto u = g_users.find(nk);
	if (u == g_users.end()) return;
	u->second.spam.erase(ckey);
	u->second.flood.erase(ckey);
	u->second.acc.erase(ckey);
}

void Tick() {
	const time_t now = time(0);
	std::vector<std::string> names;
	{
		std::lock_guard<std::mutex> g(g_mtx);
		for (auto &u : g_users) names.push_back(u.first);
	}
	// User::FindUser toca Users: se consulta fuera del cerrojo de SpamServ
	std::vector<std::string> gone;
	for (auto &n : names)
		if (User::FindUser(n) == false) gone.push_back(n);
	std::lock_guard<std::mutex> g(g_mtx);
	for (auto &n : gone) {
		auto u = g_users.find(n);
		if (u != g_users.end() && now - u->second.seen > 60) g_users.erase(u);
	}
	for (auto k = g_killed.begin(); k != g_killed.end();)
		if (now - k->second.second > KILL_EXPIRE) k = g_killed.erase(k); else ++k;
	for (auto c = g_cache.begin(); c != g_cache.end();)
		if (now - c->second.loaded > 300) c = g_cache.erase(c); else ++c;
	for (auto n = g_neg.begin(); n != g_neg.end();)
		if (now - n->second > 300) n = g_neg.erase(n); else ++n;
}

} // namespace SpamServ
