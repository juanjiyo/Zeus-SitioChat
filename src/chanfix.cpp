#include "chanfix.h"
#include "ZeusiRCd.h"
#include "Config.h"
#include "Server.h"
#include "Utils.h"
#include "db.h"
#include "debugserv.h"

#include <map>
#include <string>
#include <vector>
#include <ctime>
#include <cstdlib>

static std::map<std::string, time_t> sinOps;	// canal -> desde cuando no tiene @ ni %

std::string ChanFix::Svc() {
	return config["chanfixserv"].IsDefined() ? config["chanfixserv"].as<std::string>() : std::string("ChanFix");
}

bool ChanFix::Enabled(int &delay) {
	delay = 300;
	YAML::Node n = config["chanfix"];
	if (!n || !n["enabled"] || n["enabled"].as<bool>(false) == false)
		return false;
	if (n["delay"]) {
		delay = n["delay"].as<int>(300);
		if (delay < 30)
			delay = 30;
	}
	return true;
}

int ChanFix::MinUsers() {
	YAML::Node n = config["chanfix"];
	if (n && n["min_users"]) {
		int v = n["min_users"].as<int>(3);
		return v < 1 ? 1 : v;
	}
	return 3;
}

time_t ChanFix::OplessSince(const std::string &chan) {
	for (auto &par : sinOps)
		if (strcasecmp(par.first.c_str(), chan.c_str()) == 0)
			return par.second;
	return 0;
}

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

ChanFix::Info ChanFix::Get(const std::string &chan) {
	Info i;
	if (chan.empty() || DB::EscapeChar(chan) == true)
		return i;
	auto rows = DB::SQLiteReturnVectorVector("SELECT NOFIX_BY, NOFIX_MOTIVO, NOFIX_T, MARK_BY, MARK_NOTA, MARK_T FROM CHANFIX WHERE CANAL='" + chan + "';");
	if (rows.empty() || rows[0].size() < 6)
		return i;
	i.nofixBy = rows[0][0];
	i.nofixReason = rows[0][1];
	i.nofixTime = (time_t) atoll(rows[0][2].c_str());
	i.markBy = rows[0][3];
	i.markNote = rows[0][4];
	i.markTime = (time_t) atoll(rows[0][5].c_str());
	i.nofix = i.nofixTime != 0;
	i.mark = i.markTime != 0;
	return i;
}

static bool Save(const std::string &chan, const ChanFix::Info &i) {
	if (i.nofix == false && i.mark == false)
		return Exec("DELETE FROM CHANFIX WHERE CANAL='" + chan + "';");
	return Exec("REPLACE INTO CHANFIX VALUES ('" + chan + "', '" + (i.nofix ? i.nofixBy : "") + "', '" + (i.nofix ? i.nofixReason : "") + "', " + std::to_string(i.nofix ? (long long) i.nofixTime : 0LL) + ", '" + (i.mark ? i.markBy : "") + "', '" + (i.mark ? i.markNote : "") + "', " + std::to_string(i.mark ? (long long) i.markTime : 0LL) + ");");
}

bool ChanFix::SetNoFix(const std::string &chan, bool on, const std::string &by, const std::string &reason) {
	Info i = Get(chan);
	i.nofix = on;
	i.nofixBy = by;
	i.nofixReason = reason;
	i.nofixTime = on ? time(0) : 0;
	return Save(chan, i);
}

bool ChanFix::SetMark(const std::string &chan, bool on, const std::string &by, const std::string &note) {
	Info i = Get(chan);
	i.mark = on;
	i.markBy = by;
	i.markNote = note;
	i.markTime = on ? time(0) : 0;
	return Save(chan, i);
}

bool ChanFix::IsNoFix(const std::string &chan) {
	return Get(chan).nofix;
}

std::string ChanFix::Fix(Channel *chan, bool manual) {
	int delay;
	Enabled(delay);
	const time_t now = time(0);
	const std::string svc = Svc();

	// El candidato es quien lleva mas tiempo dentro (en automatico, con al menos "delay" segundos).
	// Los usuarios identificados (+r) van antes que los que no lo estan.
	User *mejor = nullptr;
	time_t mejorT = now;
	bool mejorR = false;
	for (User *u : chan->Snapshot()) {
		if (u == nullptr || u->bShunned == true || u->getMode('B') == true)
			continue;
		time_t t = now;
		auto j = chan->joined.find(u);
		if (j != chan->joined.end())
			t = j->second;
		else if (manual == false)
			continue;
		if (manual == false && now - t < delay)
			continue;
		const bool r = u->getMode('r');
		if (mejor == nullptr || (r && !mejorR) || (r == mejorR && t < mejorT)) {
			mejor = u;
			mejorT = t;
			mejorR = r;
		}
	}
	if (mejor == nullptr)
		return "";

	chan->broadcast(":" + svc + " MODE " + chan->name + " +o " + mejor->mNickName);
	chan->GiveOperator(mejor);
	Server::Send("CMODE " + svc + " " + chan->name + " +o " + mejor->mNickName);
	for (User *u : chan->Snapshot())
		if (u->is_local == true)
			u->deliver(":" + svc + " NOTICE " + chan->name + " :" + Utils::make_string(u->mLang, "The channel had no operators, so %s has been given operator status (ChanFix).", mejor->mNickName.c_str()));
	DebugServ::say("CHANFIX", DebugServ::BLUE + chan->name + " " + DebugServ::C + "sin operadores: ChanFix da @ a" + DebugServ::BLUE + " " + mejor->mNickName);
	return mejor->mNickName;
}

void ChanFix::Tick() {
	int delay;
	if (Enabled(delay) == false) {
		sinOps.clear();
		return;
	}
	const time_t now = time(0);

	std::vector<std::string> nombres;
	for (auto &par : Channels)
		nombres.push_back(par.first);

	std::map<std::string, time_t> vistos;
	for (const std::string &nombre : nombres) {
		auto it = Channels.find(nombre);
		if (it == Channels.end() || it->second == nullptr)
			continue;
		Channel *chan = it->second;
		// Solo canales sin registrar y sin autoridad: con ops, halfops o registrados no se toca
		if (chan->mode_r == true || chan->users.empty() == true || chan->operators.empty() == false || chan->halfoperators.empty() == false)
			continue;
		// Con pocos usuarios no se arregla (y el contador de espera vuelve a empezar)
		if ((int) chan->users.size() < MinUsers())
			continue;
		time_t desde = now;
		auto prev = sinOps.find(nombre);
		if (prev != sinOps.end())
			desde = prev->second;
		vistos[nombre] = desde;
		if (now - desde < delay)
			continue;
		if (IsNoFix(chan->name) == true)
			continue;
		if (Fix(chan, false) != "")
			vistos.erase(nombre);
	}
	sinOps.swap(vistos);	// descarta los canales que ya tienen ops o han desaparecido
}
