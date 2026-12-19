#include "clones.h"
#include "ZeusiRCd.h"
#include "Config.h"
#include "Server.h"
#include "Utils.h"
#include "db.h"
#include "debugserv.h"
#include "services.h"

#include <arpa/inet.h>
#include <cstdlib>

static const char *COLS = "SELECT IP, VALUE, ADDED, DATE, COALESCE(EXPIRES,0), COALESCE(NICK,'') FROM EXCEPTIONS WHERE OPTION='clon'";

std::string Clones::Svc() {
	return config["clonesserv"].IsDefined() ? config["clonesserv"].as<std::string>() : std::string("CLoNeS");
}

bool Clones::ValidIP(const std::string &ip) {
	if (ip.empty() || ip.size() > 45)
		return false;
	unsigned char buf[sizeof(struct in6_addr)];
	return inet_pton(AF_INET, ip.c_str(), buf) == 1 || inet_pton(AF_INET6, ip.c_str(), buf) == 1;
}

bool Clones::ParseDuration(const std::string &text, time_t &seconds) {
	if (text.size() < 2 || text.size() > 9)
		return false;
	const char unidad = tolower(text.back());
	const std::string num = text.substr(0, text.size() - 1);
	if (num.find_first_not_of("0123456789") != std::string::npos)
		return false;
	const long long n = atoll(num.c_str());
	if (n < 1 || n > 100000)
		return false;
	long long dias;
	if (unidad == 'd') dias = n;
	else if (unidad == 'm') dias = n * 30;
	else if (unidad == 'y') dias = n * 365;
	else return false;
	if (dias > 3650)	// 10 años como maximo
		return false;
	seconds = (time_t) (dias * 86400);
	return true;
}

static bool Exec(const std::string &sql) {
	return ChanServ::ExecDB(sql);
}

static Clones::Entry FromRow(const std::vector<std::string> &r) {
	Clones::Entry e;
	if (r.size() < 6)
		return e;
	e.ip = r[0];
	e.clones = atoi(r[1].c_str());
	e.author = r[2];
	e.created = (time_t) atoll(r[3].c_str());
	e.expires = (time_t) atoll(r[4].c_str());
	e.nick = r[5];
	e.type = e.expires == 0 ? "perm" : "temp";
	return e;
}

static std::string Now() {
	return std::to_string((long long) time(0));
}

unsigned int Clones::Limit(const std::string &ip) {
	if (ip.empty() || DB::EscapeChar(ip) == true)
		return 0;
	int n = DB::SQLiteReturnInt("SELECT COALESCE(MAX(VALUE+0),0) FROM EXCEPTIONS WHERE IP='" + ip + "' AND OPTION='clon' AND (COALESCE(EXPIRES,0)=0 OR EXPIRES>" + Now() + ");");
	return n > 0 ? (unsigned int) n : 0;
}

bool Clones::FindNick(const std::string &nick, Entry &e) {
	if (nick.empty() || DB::EscapeChar(nick) == true)
		return false;
	auto rows = DB::SQLiteReturnVectorVector(std::string(COLS) + " AND LOWER(COALESCE(NICK,''))=LOWER('" + nick + "');");
	if (rows.empty() || rows[0].size() < 6)
		return false;
	e = FromRow(rows[0]);
	return true;
}

bool Clones::FindIP(const std::string &ip, Entry &e) {
	if (ip.empty() || DB::EscapeChar(ip) == true)
		return false;
	auto rows = DB::SQLiteReturnVectorVector(std::string(COLS) + " AND IP='" + ip + "' ORDER BY COALESCE(NICK,'');");
	if (rows.empty() || rows[0].size() < 6)
		return false;
	e = FromRow(rows[0]);
	return true;
}

bool Clones::Find(const std::string &target, Entry &e) {
	return ValidIP(target) ? FindIP(target, e) : FindNick(target, e);
}

std::vector<Clones::Entry> Clones::List() {
	std::vector<Entry> v;
	for (auto &r : DB::SQLiteReturnVectorVector(std::string(COLS) + " ORDER BY LOWER(COALESCE(NICK,'')), IP;"))
		if (r.size() >= 6)
			v.push_back(FromRow(r));
	return v;
}

static std::string KeyWhere(const Clones::Entry &e) {
	if (e.nick.empty() == false)
		return "OPTION='clon' AND LOWER(COALESCE(NICK,''))=LOWER('" + e.nick + "')";
	return "OPTION='clon' AND IP='" + e.ip + "' AND COALESCE(NICK,'')=''";
}

bool Clones::Save(const Entry &e) {
	if ((e.ip.empty() == false && ValidIP(e.ip) == false) || (e.ip.empty() && e.nick.empty()))
		return false;
	if (DB::EscapeChar(e.author) == true || DB::EscapeChar(e.nick) == true)
		return false;
	// EXCEPTIONS no tiene clave unica: se borra la anterior y se inserta la nueva
	if (Exec("DELETE FROM EXCEPTIONS WHERE " + KeyWhere(e) + ";") == false)
		return false;
	return Exec("INSERT INTO EXCEPTIONS (IP, OPTION, VALUE, ADDED, DATE, EXPIRES, NICK) VALUES ('" + e.ip + "', 'clon', " + std::to_string(e.clones) + ", '" + e.author + "', " + std::to_string((long long) e.created) + ", " + std::to_string((long long) e.expires) + ", '" + e.nick + "');");
}

bool Clones::Delete(const Entry &e) {
	if (DB::EscapeChar(e.nick) == true || DB::EscapeChar(e.ip) == true || (e.nick.empty() && e.ip.empty()))
		return false;
	return Exec("DELETE FROM EXCEPTIONS WHERE " + KeyWhere(e) + ";");
}

void Clones::Follow(const std::string &nick, const std::string &ip) {
	if (Server::HUBExiste() == false || ValidIP(ip) == false || ip == "127.0.0.1" || ip == "::1")
		return;
	Entry e;
	if (FindNick(nick, e) == false || e.ip == ip)
		return;
	if (e.expires != 0 && e.expires <= time(0))
		return;
	if (DB::EscapeChar(ip) == true)
		return;
	if (Exec("UPDATE EXCEPTIONS SET IP='" + ip + "' WHERE " + KeyWhere(e) + ";") == false)
		return;
	DebugServ::say("CLONES", DebugServ::BLUE + "Iline de " + e.nick + " movida:" + DebugServ::C + " " + (e.ip.empty() ? std::string("-") : e.ip) + " -> " + ip);
}

void Clones::Tick() {
	if (Server::HUBExiste() == false)
		return;
	auto rows = DB::SQLiteReturnVectorVector(std::string(COLS) + " AND COALESCE(EXPIRES,0)>0 AND EXPIRES<=" + Now() + ";");
	for (auto &r : rows) {
		Entry e = FromRow(r);
		if ((e.ip.empty() && e.nick.empty()) || Delete(e) == false)
			continue;
		const std::string label = e.nick.empty() ? e.ip : e.nick;
		DebugServ::say("CLONES", DebugServ::BLUE + "Iline expirada y eliminada:" + DebugServ::C + " " + label + " (" + std::to_string(e.clones) + " clones, " + e.author + ")");
		std::vector<std::string> avisar;
		if (e.nick.empty() == false)
			avisar.push_back(e.nick);
		if (e.author.empty() == false && strcasecmp(e.author.c_str(), e.nick.c_str()) != 0)
			avisar.push_back(e.author);
		for (const std::string &quien : avisar) {
			if (User::FindUser(quien) == true) {
				User *u = User::GetUser(quien);
				if (u && u->is_local == true)
					u->deliver(":" + Svc() + " NOTICE " + u->mNickName + " :" + Utils::make_string(u->mLang, "Your iline for %s has expired and has been deleted.", label.c_str()));
			}
		}
	}
}
