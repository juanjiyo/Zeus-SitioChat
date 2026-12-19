#ifndef CHANMODES_H
#define CHANMODES_H
// Modos de canal estilo ChatHispano (15-dic). Todo inline: lo incluyen los modulos y src/.
#include "ZeusiRCd.h"
#include "db.h"
#include "Server.h"
#include "Utils.h"
#include "services.h"
#include "debugserv.h"
#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <tuple>
#include <string>
#include <vector>

namespace ChanModes {

static const std::string FLAGS = "intspCSTOKumMNRzWQ"; // sin parametro
static const std::string PARAMS = "ldJjFExyH";     // con parametro al activar
static const std::string OPTIONS = "kf";               // existen solo como opcion de CS SET, no son letras de /mode

inline std::string lc(std::string s) { std::transform(s.begin(), s.end(), s.begin(), ::tolower); return s; }
inline bool isflag(char c) { return FLAGS.find(c) != std::string::npos; }
inline bool isparam(char c) { return PARAMS.find(c) != std::string::npos; }
inline bool known(char c) { return isflag(c) || isparam(c) || c == 'e'; }
inline bool digits(const std::string &s) { return !s.empty() && s.size() < 7 && s.find_first_not_of("0123456789") == std::string::npos; }

// "n:s" -> n eventos en s segundos
inline bool nsecs(const std::string &s, int &n, int &secs) {
	size_t p = s.find(':');
	if (p == std::string::npos || !digits(s.substr(0, p)) || !digits(s.substr(p + 1))) return false;
	n = atoi(s.substr(0, p).c_str());
	secs = atoi(s.substr(p + 1).c_str());
	return n >= 1 && n <= 255 && secs >= 1 && secs <= 86400;
}

inline bool valid(char c, const std::string &p) {
	int n = 0, s = 0;
	switch (c) {
		case 'l': return digits(p) && atoi(p.c_str()) >= 1 && atoi(p.c_str()) <= 100000;
		case 'd': case 'J': return digits(p) && atoi(p.c_str()) >= 1 && atoi(p.c_str()) <= 3600;
		case 'H': return nsecs(p, n, s) && n <= 50 && s <= 1440;
		default: return nsecs(p, n, s);
	}
}

// Las mascaras acaban en SQL (CMODOS) y en el enlace: solo caracteres seguros.
inline bool validmask(const std::string &m) {
	return !m.empty() && m.size() <= 100 && m.find_first_of(" '\";\\|,\r\n") == std::string::npos;
}
inline std::string normmask(std::string m) {
	if (m.find('!') == std::string::npos && m.find('@') == std::string::npos) return m + "!*@*";
	if (m.find('!') == std::string::npos) return "*!" + m;
	return m;
}

// Cambia el estado. Devuelve true si algo cambio.
inline bool apply(Channel *c, char m, bool add, const std::string &p = "") {
	bool changed = false;
	channel_mtx.lock();
	if (isflag(m)) {
		size_t pos = c->cflags.find(m);
		if (add && pos == std::string::npos) { c->cflags.push_back(m); changed = true; }
		else if (!add && pos != std::string::npos) { c->cflags.erase(pos, 1); changed = true; }
	} else if (isparam(m)) {
		if (add) {
			auto it = c->cparam.find(m);
			if (it == c->cparam.end() || it->second != p) { c->cparam[m] = p; changed = true; }
		} else if (c->cparam.erase(m) > 0) changed = true;
	} else if (m == 'e') {
		if (add) changed = c->excepts.insert(lc(p)).second;
		else changed = c->excepts.erase(lc(p)) > 0;
	}
	channel_mtx.unlock();
	return changed;
}

inline std::string modestring(Channel *c) {
	std::string f = "+";
	if (ChanServ::IsRegistered(c->name) == true) f += 'r';
	f += c->cflags;
	std::string p;
	for (auto &kv : c->cparam) { f += kv.first; p += " " + kv.second; }
	return f + p;
}

// --- persistencia (canales registrados): CANALES.CMODOS = "flags|l=20;d=5|mask;mask" ---
inline std::vector<std::string> splitc(const std::string &s, char sep) {
	std::vector<std::string> out;
	size_t st = 0, pos;
	while ((pos = s.find(sep, st)) != std::string::npos) { out.push_back(s.substr(st, pos - st)); st = pos + 1; }
	out.push_back(s.substr(st));
	return out;
}

inline std::string serialize(Channel *c) {
	std::string s = c->cflags.empty() ? "-" : c->cflags;
	s += "|";
	bool first = true;
	for (auto &kv : c->cparam) { if (!first) s += ";"; first = false; s += std::string(1, kv.first) + "=" + kv.second; }
	s += "|";
	first = true;
	for (auto &m : c->excepts) { if (!first) s += ";"; first = false; s += m; }
	return s;
}

inline void deserialize(Channel *c, const std::string &s) {
	channel_mtx.lock(); c->cflags.clear(); c->cparam.clear(); c->excepts.clear(); channel_mtx.unlock();
	std::vector<std::string> parts = splitc(s, '|');
	if (parts.size() != 3) { apply(c, 'n', true); apply(c, 't', true); return; }   // sin personalizar: +nt
	if (parts[0] != "-") for (char f : parts[0]) if (isflag(f)) apply(c, f, true);
	for (auto &kv : splitc(parts[1], ';'))
		if (kv.size() > 2 && kv[1] == '=' && isparam(kv[0]) && valid(kv[0], kv.substr(2))) apply(c, kv[0], true, kv.substr(2));
	for (auto &m : splitc(parts[2], ';'))
		if (validmask(m)) apply(c, 'e', true, m);
}

inline void save(Channel *c);

// --- MLOCK (candado de modos de CHaN): CHANINFO campo MLOCK = "flags+|l=20;d=5|modos-" (ej. "nt|l=20|mi") ---
// Los modos "+" quedan siempre puestos (los de parametro con su valor), los "-" siempre quitados. Solo letras de /mode (FLAGS y PARAMS).
struct MLock {
	std::string plus;                 // modos sin parametro que deben estar puestos
	std::map<char, std::string> pp;   // modos con parametro que deben estar puestos, con su valor
	std::string minus;                // modos que deben estar quitados
	bool empty() const { return plus.empty() && pp.empty() && minus.empty(); }
};
struct MChange { char sign; char letter; std::string param; };

inline std::string mlock_serialize(const MLock &m) {
	std::string s = m.plus + "|";
	bool first = true;
	for (auto &kv : m.pp) { if (!first) s += ";"; first = false; s += std::string(1, kv.first) + "=" + kv.second; }
	return s + "|" + m.minus;
}

inline MLock mlock_parse(const std::string &s) {
	MLock m;
	std::vector<std::string> parts = splitc(s, '|');
	if (parts.size() != 3) return m;
	for (char c : parts[0]) if (isflag(c)) m.plus.push_back(c);
	for (auto &kv : splitc(parts[1], ';'))
		if (kv.size() > 2 && kv[1] == '=' && isparam(kv[0]) && valid(kv[0], kv.substr(2))) m.pp[kv[0]] = kv.substr(2);
	for (char c : parts[2]) if (isflag(c) || isparam(c)) m.minus.push_back(c);
	return m;
}

inline MLock mlock_get(const std::string &chan) {
	if (ChanServ::IsRegistered(chan) == false) return MLock();
	return mlock_parse(ChanServ::GetInfo(chan, "MLOCK"));
}

// Texto legible: "+nt-i", o con parametros: "+ntl-i 20"
inline std::string mlock_text(const MLock &m) {
	std::string out, p;
	if (!m.plus.empty() || !m.pp.empty()) {
		out = "+" + m.plus;
		for (auto &kv : m.pp) { out += kv.first; p += " " + kv.second; }
	}
	if (!m.minus.empty()) out += "-" + m.minus;
	return out + p;
}

// ¿El candado impide este cambio de modo?
inline bool mlock_blocks(const MLock &m, char c, bool add, const std::string &p) {
	if (m.empty()) return false;
	if (add) {
		if (m.minus.find(c) != std::string::npos) return true;
		auto it = m.pp.find(c);
		return it != m.pp.end() && it->second != p;
	}
	return m.plus.find(c) != std::string::npos || m.pp.count(c) > 0;
}

// Lleva el canal al estado del candado. Devuelve lo que ha cambiado (vacio si ya lo cumplia).
inline std::vector<MChange> mlock_enforce(Channel *c, const MLock &m) {
	std::vector<MChange> v;
	for (char f : m.plus) if (apply(c, f, true)) v.push_back({'+', f, ""});
	for (auto &kv : m.pp) if (apply(c, kv.first, true, kv.second)) v.push_back({'+', kv.first, kv.second});
	for (char f : m.minus) if (apply(c, f, false)) v.push_back({'-', f, ""});
	return v;
}

// Anuncia al canal y a la red los cambios que ha hecho el candado, y guarda los modos del canal.
inline void mlock_announce(Channel *c, const std::string &svc, const std::vector<MChange> &v) {
	if (v.empty()) return;
	std::string ms, ps;
	char ls = 0;
	for (auto &a : v) {
		if (a.sign != ls) { ms.push_back(a.sign); ls = a.sign; }
		ms.push_back(a.letter);
		if (!a.param.empty()) ps += " " + a.param;
	}
	c->broadcast(":" + svc + " MODE " + c->name + " " + ms + ps);
	for (auto &a : v)
		Server::Send("CMODE " + svc + " " + c->name + " " + std::string(1, a.sign) + std::string(1, a.letter) + (a.param.empty() ? "" : " " + a.param));
	save(c);
}

inline void init(Channel *c) {
	std::string v;
	if (ChanServ::IsRegistered(c->name) == true)
		v = DB::SQLiteReturnString("SELECT CMODOS FROM CANALES WHERE NOMBRE='" + c->name + "';");
	deserialize(c, v);
	// El candado de CHaN manda sobre los modos guardados: al crearse el canal se le aplica
	if (ChanServ::IsRegistered(c->name) == true) {
		MLock lk = mlock_get(c->name);
		if (!lk.empty()) mlock_enforce(c, lk);
	}
}

inline void save(Channel *c) {
	if (ChanServ::IsRegistered(c->name) == false) return;
	std::string sql = "UPDATE CANALES SET CMODOS='" + serialize(c) + "' WHERE NOMBRE='" + c->name + "';";
	DB::SQLiteNoReturn(sql);
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
}

// --- excepciones y bans ---
inline bool excepted(Channel *c, User *u) {
	if (c->excepts.empty()) return false;
	std::string a = lc(u->mNickName + "!" + u->mIdent + "@" + u->mCloak);
	std::string b = lc(u->mNickName + "!" + u->mIdent + "@" + u->mvHost);
	for (auto &m : c->excepts)
		if (Utils::Match(m.c_str(), a.c_str()) == 1 || Utils::Match(m.c_str(), b.c_str()) == 1) return true;
	return false;
}
inline bool banned(Channel *c, User *u) {
	if (u->getMode('B') == true) return false; // bot oficial: inmune a los bans
	if (c->IsBan(u->mNickName + "!" + u->mIdent + "@" + u->mCloak) == false && c->IsBan(u->mNickName + "!" + u->mIdent + "@" + u->mvHost) == false)
		return false;
	return !excepted(c, u);
}

// --- ventanas de tiempo (+j +F +y +E +x) ---
inline int countwin(std::deque<time_t> &d, int secs) {
	time_t now = time(0);
	while (!d.empty() && now - d.front() >= secs) d.pop_front();
	return (int) d.size();
}
inline void event(std::deque<time_t> &d) {
	channel_mtx.lock();
	d.push_back(time(0));
	if (d.size() > 300) d.pop_front();
	channel_mtx.unlock();
}
// true si ya hay n eventos en s segundos (parametro n:s del modo m)
inline bool flooded(Channel *c, char m, std::deque<time_t> &d) {
	auto it = c->cparam.find(m);
	int n = 0, s = 0;
	if (it == c->cparam.end() || !nsecs(it->second, n, s)) return false;
	channel_mtx.lock();
	int cnt = countwin(d, s);
	channel_mtx.unlock();
	return cnt >= n;
}

// --- historial (+H lineas:minutos) ---
inline void record(User *u, Channel *c, const std::string &text) {
	auto it = c->cparam.find('H');
	int n = 0, m = 0;
	if (it == c->cparam.end() || !nsecs(it->second, n, m)) return;
	channel_mtx.lock();
	c->history.emplace_back(time(0), u->messageHeader(), text);
	while ((int) c->history.size() > n) c->history.pop_front();
	channel_mtx.unlock();
}
inline void replay(User *u, Channel *c) {
	auto it = c->cparam.find('H');
	int n = 0, m = 0;
	if (it == c->cparam.end() || !nsecs(it->second, n, m)) return;
	std::vector<std::string> out;
	time_t now = time(0);
	channel_mtx.lock();
	for (auto &h : c->history)
		if (now - std::get<0>(h) < m * 60) out.push_back(std::get<1>(h) + "PRIVMSG " + c->name + " " + std::get<2>(h));
	channel_mtx.unlock();
	size_t start = out.size() > (size_t) n ? out.size() - n : 0;
	for (size_t i = start; i < out.size(); i++) u->deliver(out[i]);
}

// --- entrada: devuelve la linea de error (para SendAsServer) o "" si puede pasar ---
inline std::string joincheck(User *u, Channel *c) {
	if (u->getMode('o') == true) return "";
	const std::string pre = " " + u->mNickName + " " + c->name + " :";
	if (c->hasflag('O')) return "520" + pre + "Solo los operadores de la red pueden entrar (+O)";
	if (c->hasflag('R') && u->getMode('r') == false) return "477" + pre + "Cannot join channel (+R): solo nicks registrados";
	if (c->hasflag('z') && u->getMode('z') == false) return "489" + pre + "Cannot join channel (+z): solo conexiones seguras (SSL/TLS)";
	if (c->hasflag('Q') && u->getMode('r') == false && u->getMode('w') == false) return "477" + pre + "Cannot join channel (+Q): solo nicks registrados o webchat";
	if (banned(c, u)) return "474" + pre + "Cannot join channel (+b)";
	if (c->hasflag('i') && c->invited.count(lc(u->mNickName)) == 0) return "473" + pre + "Cannot join channel (+i)";
	auto l = c->cparam.find('l');
	if (l != c->cparam.end() && (int) c->users.size() >= atoi(l->second.c_str())) return "471" + pre + "Cannot join channel (+l)";
	auto k = c->kicked.find(lc(u->mNickName));
	auto J = c->cparam.find('J');
	if (k != c->kicked.end() && J != c->cparam.end() && time(0) - k->second < atoi(J->second.c_str()))
		return "474" + pre + "Cannot join channel (+J): te expulsaron hace poco";
	if (flooded(c, 'j', c->ev_join)) return "474" + pre + "Cannot join channel (+j): demasiadas entradas seguidas";
	if (flooded(c, 'y', c->ev_jpn)) return "474" + pre + "Cannot join channel (+y): demasiada actividad";
	return "";
}
inline void onjoin(User *u, Channel *c) {
	channel_mtx.lock();
	c->invited.erase(lc(u->mNickName));
	c->kicked.erase(lc(u->mNickName));
	c->joined[u] = time(0);
	channel_mtx.unlock();
	event(c->ev_join);
	event(c->ev_jpn);
	replay(u, c);
}
// cambios de nick: +F (solo nicks) y +y (joins, parts y nicks)
inline bool nickblocked(Channel *c) { return flooded(c, 'F', c->ev_nick) || flooded(c, 'y', c->ev_jpn); }
inline void nickevent(User *u) {
	for (auto *c : u->channels) {
		if (c->cparam.count('F')) event(c->ev_nick);
		if (c->cparam.count('y')) event(c->ev_jpn);
	}
}

// --- hablar: quita formato con +S y devuelve el error o "" ---
inline void strip(std::string &t) {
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
	t = o;
}
inline std::string speakcheck(User *u, Channel *c, std::string &text, bool notice) {
	const bool op = u->getMode('o') == true || c->IsOperator(u) || c->IsHalfOperator(u);
	const std::string pre = "404 " + u->mNickName + " " + c->name + " :";
	if (c->hasflag('C') && !op && text.find('\001') != std::string::npos && text.find("\001ACTION") == std::string::npos)
		return pre + "Cannot send to channel (+C)";
	if (notice && c->hasflag('T') && !op)
		return pre + "Cannot send to channel (+T)";
	if (!op && !c->IsVoice(u)) {
		if (c->hasflag('m')) return pre + "Cannot send to channel (+m)";
		if (c->hasflag('M') && u->getMode('r') == false) return pre + "Cannot send to channel (+M): solo registrados";
		if (c->hasflag('W') && u->getMode('r') == false && u->getMode('w') == false) return pre + "Cannot send to channel (+W): solo registrados o webchat";
	}
	if (!op && !c->IsVoice(u)) {
		auto d = c->cparam.find('d');
		auto j = c->joined.find(u);
		if (d != c->cparam.end() && j != c->joined.end()) {
			int espera = atoi(d->second.c_str()) - (int) (time(0) - j->second);
			if (espera > 0) return pre + "Cannot send to channel (+d): espera " + std::to_string(espera) + " s";
		}
	}
	if (!op) {
		int n = 0, s = 0;
		auto e = c->cparam.find('E');
		if (e != c->cparam.end() && nsecs(e->second, n, s)) {      // el mismo usuario repite el mismo texto
			channel_mtx.lock();
			auto &r = c->repeat[u];
			if (r.first != text) { r.first = text; r.second.clear(); }
			bool block = countwin(r.second, s) >= n;
			if (!block) r.second.push_back(time(0));
			channel_mtx.unlock();
			if (block) return pre + "Cannot send to channel (+E): texto repetido";
		}
		auto x = c->cparam.find('x');
		if (x != c->cparam.end() && nsecs(x->second, n, s)) {      // el mismo texto, venga de quien venga
			channel_mtx.lock();
			if (c->x_text != text) { c->x_text = text; c->ev_text.clear(); }
			bool block = countwin(c->ev_text, s) >= n;
			if (!block) c->ev_text.push_back(time(0));
			channel_mtx.unlock();
			if (block) return pre + "Cannot send to channel (+x): texto repetido en el canal";
		}
	}
	if (c->hasflag('S')) strip(text);
	return "";
}

// --- /mode: procesa las letras nuevas. true = todo tratado; false = queda el resto (b B o h v) en results/message ---
inline bool handle(User *user, Channel *chan, std::vector<std::string> &results, std::string &message) {
	if (results.size() < 3) return false;
	const std::string nick = user->mNickName;
	if (results.size() == 3 && (results[2] == "e" || results[2] == "+e")) {
		for (auto &m : chan->excepts)
			user->SendAsServer("348 " + nick + " " + chan->name + " " + m + " " + config["serverName"].as<std::string>() + " 0");
		user->SendAsServer("349 " + nick + " " + chan->name + " :End of channel exception list");
		return true;
	}
	const MLock lock = mlock_get(chan->name);
	struct Ch { char sign; char letter; std::string param; };
	std::vector<Ch> applied;
	std::string legacy;
	std::vector<std::string> lparams;
	int legacyletters = 0, count = 0;
	bool add = true;
	size_t pi = 3;
	for (char c : results[2]) {
		if (c == '+' || c == '-') { add = (c == '+'); legacy.push_back(c); continue; }
		if (++count > 6) break;
		const std::string L(1, c);
		if (known(c)) {
			if (c == 'O' && user->getMode('o') == false) {
				user->SendAsServer("481 " + nick + " :Permission Denied- solo un IRCop puede cambiar el modo +O");
				continue;
			}
			std::string p;
			if (c == 'e' || (isparam(c) && add)) {
				if (pi >= results.size()) {
					user->SendAsServer("696 " + nick + " " + chan->name + " " + L + " * :Falta el parametro del modo " + L);
					continue;
				}
				p = results[pi++];
				if (c == 'e') {
					if (!validmask(p)) { user->SendAsServer("696 " + nick + " " + chan->name + " " + L + " " + p + " :Mascara no valida"); continue; }
					p = normmask(p);
				} else if (!valid(c, p)) {
					user->SendAsServer("696 " + nick + " " + chan->name + " " + L + " " + p + " :Parametro no valido para +" + L);
					continue;
				}
			}
			if (mlock_blocks(lock, c, add, p)) {
				user->SendAsServer("742 " + nick + " " + chan->name + " " + L + " " + mlock_text(lock) + " :" + Utils::make_string(user->mLang, "The mode lock (MLOCK) of the channel does not allow changing this mode."));
				continue;
			}
			if (apply(chan, c, add, p))
				applied.push_back({add ? '+' : '-', c, (isparam(c) && !add) ? "" : p});
		} else if (std::string("bBohv").find(c) != std::string::npos) {
			legacy.push_back(c);
			legacyletters++;
			if (pi < results.size()) lparams.push_back(results[pi++]);
		} else if (OPTIONS.find(c) != std::string::npos) {
			if (c == 'k' || (c == 'f' && add)) pi++;
			user->SendAsServer("472 " + nick + " " + L + " :Ese ajuste de canal es una opcion de ChanServ (CS SET), no una letra de /mode");
		} else {
			if (c != 'r') user->SendAsServer("472 " + nick + " " + L + " :is an unknown mode char to me");
		}
	}
	if (!applied.empty()) {
		std::string ms, ps;
		char ls = 0;
		for (auto &a : applied) {
			if (a.sign != ls) { ms.push_back(a.sign); ls = a.sign; }
			ms.push_back(a.letter);
			if (!a.param.empty()) ps += " " + a.param;
		}
		chan->broadcast(user->messageHeader() + "MODE " + chan->name + " " + ms + ps);
		DebugServ::say("MODE", DebugServ::BLUE + nick + " " + DebugServ::C + "cambia modos de" + DebugServ::BLUE + " " + chan->name + " " + DebugServ::C + "a" + DebugServ::BLUE + " " + ms + ps);
		for (auto &a : applied)
			Server::Send("CMODE " + nick + " " + chan->name + " " + std::string(1, a.sign) + std::string(1, a.letter) + (a.param.empty() ? "" : " " + a.param));
		save(chan);
	}
	if (legacyletters == 0) return true;
	results.clear();
	results.push_back("MODE");
	results.push_back(chan->name);
	results.push_back(legacy);
	message = "MODE " + chan->name + " " + legacy;
	for (auto &p : lparams) { results.push_back(p); message += " " + p; }
	return false;
}

} // namespace ChanModes
#endif
