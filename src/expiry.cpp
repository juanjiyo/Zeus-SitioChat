#include "expiry.h"
#include "ZeusiRCd.h"
#include "Config.h"
#include "Server.h"
#include "Utils.h"
#include "db.h"
#include "debugserv.h"
#include "services.h"
#include "staffrank.h"

#include <string>
#include <vector>
#include <ctime>
#include <cstdlib>
#include <set>

static time_t proximo = 0;
static const unsigned int MAX_POR_PASADA = 50;

// Ejecuta una sentencia y la replica como el resto de cambios de la base de datos
static bool Exec(std::string sql) {
	if (DB::SQLiteNoReturn(sql) == false)
		return false;
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
	return true;
}

static long long Num(const std::string &s) {
	return atoll(s.c_str());
}

bool Expiry::IsNoExpire(const std::string &name) {
	if (name.empty() || DB::EscapeChar(name) == true)
		return false;
	return DB::SQLiteReturnString("SELECT NOMBRE FROM NOEXPIRE WHERE NOMBRE='" + name + "';") != "";
}

bool Expiry::SetNoExpire(const std::string &name, bool on, const std::string &who) {
	if (name.empty() || DB::EscapeChar(name) == true || DB::EscapeChar(who) == true)
		return false;
	return Exec(on ? "INSERT INTO NOEXPIRE VALUES ('" + name + "', '" + who + "', " + std::to_string((long long) time(0)) + ");" : "DELETE FROM NOEXPIRE WHERE NOMBRE='" + name + "';");
}

void Expiry::Tick() {
	YAML::Node n = config["expiry"];
	if (!n || !n["enabled"] || n["enabled"].as<bool>(false) == false)
		return;
	const time_t now = time(0);
	// Tras arrancar se espera 10 minutos (los usuarios aun se estan reconectando) y luego una pasada por hora
	if (proximo == 0)
		proximo = now + 600;
	if (now < proximo)
		return;
	proximo = now + 3600;
	if (Server::HUBExiste() == false)
		return;

	const int nickDays = n["nick_days"] ? n["nick_days"].as<int>(90) : 90;
	const int chanDays = n["channel_days"] ? n["channel_days"].as<int>(60) : 60;
	const bool dry = n["dryrun"] && n["dryrun"].as<bool>(false);
	if (nickDays < 7 || chanDays < 7)	// cinta de seguridad: nunca menos de una semana
		return;
	const long long nickLimit = (long long) nickDays * 86400;
	const long long chanLimit = (long long) chanDays * 86400;

	// 1) Canales registrados con su fundador o alguien con acceso dentro: se marcan como usados ahora
	std::vector<std::string> vivos;
	for (auto &par : Channels)
		if (par.second != nullptr && par.second->getMode('r') == true)
			vivos.push_back(par.first);
	for (const std::string &k : vivos) {
		auto it = Channels.find(k);
		if (it == Channels.end() || it->second == nullptr)
			continue;
		Channel *c = it->second;
		if (DB::EscapeChar(c->name) == true || ChanServ::IsRegistered(c->name) == false)
			continue;
		bool usado = false;
		for (User *u : c->Snapshot())
			if (u != nullptr && u->getMode('r') == true && ChanServ::Access(u->mNickName, c->name) > 0) {
				usado = true;
				break;
			}
		if (usado)
			Exec("UPDATE CANALES SET LASTUSED=" + std::to_string((long long) now) + " WHERE NOMBRE='" + c->name + "';");
	}

	// 2) Canales caducados
	std::vector<std::string> canalesBorrar;
	auto canales = DB::SQLiteReturnVectorVector("SELECT NOMBRE, REGISTERED, LASTUSED FROM CANALES;");
	for (auto &r : canales) {
		if (r.size() < 3 || r[0].empty() || DB::EscapeChar(r[0]) == true)
			continue;
		long long ultimo = Num(r[2]) > Num(r[1]) ? Num(r[2]) : Num(r[1]);
		if (ultimo <= 0 || Channel::FindChannel(r[0]) == true || Expiry::IsNoExpire(r[0]) == true)
			continue;
		if ((long long) now - ultimo > chanLimit)
			canalesBorrar.push_back(r[0]);
	}
	// 3) Nicks caducados
	std::set<std::string> perdidos;	// canales que se van a borrar (en minusculas)
	for (auto &c : canalesBorrar) {
		std::string l = c;
		for (auto &ch : l) ch = tolower((unsigned char) ch);
		perdidos.insert(l);
	}
	std::vector<std::string> nicksBorrar;
	auto nicks = DB::SQLiteReturnVectorVector("SELECT NICKNAME, REGISTERED, LASTUSED FROM NICKS;");
	for (auto &r : nicks) {
		if (r.size() < 3 || r[0].empty() || DB::EscapeChar(r[0]) == true)
			continue;
		long long ultimo = Num(r[2]) > Num(r[1]) ? Num(r[2]) : Num(r[1]);
		if (ultimo <= 0 || (long long) now - ultimo <= nickLimit)
			continue;
		if (User::FindUser(r[0]) == true || Expiry::IsNoExpire(r[0]) == true || StaffRankOfNick(r[0]) > 0 || StaffIsBot(r[0]) == true || NickServ::IsSuspended(r[0]) == true)
			continue;
		// Fundador de un canal que sigue vigente: el nick se conserva
		bool fundador = false;
		for (auto &c : canales) {
			if (c.size() < 1) continue;
			std::string l = c[0];
			for (auto &ch : l) ch = tolower((unsigned char) ch);
			if (perdidos.count(l) == 0 && ChanServ::IsFounder(r[0], c[0]) == true) {
				fundador = true;
				break;
			}
		}
		if (fundador == false)
			nicksBorrar.push_back(r[0]);
	}

	// Cinta de seguridad: si de golpe caducan demasiados (reloj o datos raros), no se toca nada
	const size_t total = canalesBorrar.size() + nicksBorrar.size();
	if (total == 0)
		return;
	if (total > MAX_POR_PASADA || (nicks.size() >= 4 && nicksBorrar.size() * 2 > nicks.size())) {
		DebugServ::say("EXPIRE", DebugServ::RED + "Caducidad cancelada:" + DebugServ::C + " demasiados registros a la vez (" + std::to_string(total) + "). Revisa la base de datos y el reloj.");
		return;
	}

	for (const std::string &c : canalesBorrar) {
		if (dry) {
			DebugServ::say("EXPIRE", DebugServ::BLUE + c + " " + DebugServ::C + "caducaría (modo prueba)");
			continue;
		}
		Exec("DELETE FROM CANALES WHERE NOMBRE='" + c + "';");
		Exec("DELETE FROM ACCESS WHERE CANAL='" + c + "';");
		Exec("DELETE FROM AKICK WHERE CANAL='" + c + "';");
		Exec("DELETE FROM CMODES WHERE CANAL='" + c + "';");
		Exec("DELETE FROM CHANFIX WHERE CANAL='" + c + "';");
		Exec("DELETE FROM CHANINFO WHERE CANAL='" + c + "';");
		Exec("DELETE FROM CHANLEVELS WHERE CANAL='" + c + "';");
		Exec("DELETE FROM MEMOS WHERE DEST='" + c + "';");
		Exec("DELETE FROM SPAMSERV WHERE CANAL='" + c + "';");
		Exec("DELETE FROM SPAMWORDS WHERE CANAL='" + c + "';");
		Exec("DELETE FROM SPAMTRUST WHERE CANAL='" + c + "';");
		DebugServ::say("EXPIRE", DebugServ::BLUE + c + " " + DebugServ::C + "canal caducado por inactividad");
	}
	for (const std::string &nk : nicksBorrar) {
		if (dry) {
			DebugServ::say("EXPIRE", DebugServ::BLUE + nk + " " + DebugServ::C + "caducaría (modo prueba)");
			continue;
		}
		std::vector<std::string> paths = DB::SQLiteReturnVector("SELECT PATH FROM PATHS WHERE OWNER='" + nk + "';");
		for (auto &p : paths)
			HostServ::DeletePath(p);
		NickServ::DropInfo(nk);
		Exec("DELETE FROM NICKS WHERE NICKNAME='" + nk + "';");
		Exec("DELETE FROM OPTIONS WHERE NICKNAME='" + nk + "';");
		Exec("DELETE FROM ACCESS WHERE USUARIO='" + nk + "';");
		Exec("DELETE FROM REQUEST WHERE OWNER='" + nk + "';");
		Exec("DELETE FROM IPVIRTUAL WHERE NICK='" + nk + "';");
		DebugServ::say("EXPIRE", DebugServ::BLUE + nk + " " + DebugServ::C + "nick caducado por inactividad");
	}
}
