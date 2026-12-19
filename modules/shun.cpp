/* SHUN +<nick|ip> <motivo> | SHUN -<nick|ip> | SHUN LIST: silencia una IP de forma persistente (OPER o superior).
 * Misma tabla y mismo efecto que OPeR SHUN: el usuario solo puede PING, PONG, QUIT y USER. */
#include "ZeusiRCd.h"
#include "debugserv.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "staffrank.h"
#include "helpfmt.h"

class CMD_Shun : public Module
{
	public:
	CMD_Shun() : Module("SHUN", 50, false) {};
	~CMD_Shun() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> r;
		Utils::split(message, r, " ");
		if (!user->bSentNick)
			return;
		auto err = [&](const std::string &txt) { user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, txt.c_str())); };
		if (StaffRankOf(user) < 2) {
			err("Your staff rank does not allow this command.");
			return;
		} else if (r.size() < 2) {
			SendNeedParams(user, "SHUN", "Syntax: SHUN +<nick|ip> <reason> | SHUN -<nick|ip> | SHUN LIST");
			return;
		} else if (Server::HUBExiste() == false) {
			err("The HUB doesnt exists, DBs are in read-only mode.");
			return;
		}
		std::string a = r[1];
		bool add = true;
		if (strcasecmp(a.c_str(), "LIST") == 0) {
			auto rows = DB::SQLiteReturnVectorVector("SELECT IP, NICK, MOTIVO FROM SHUN ORDER BY IP;");
			if (rows.empty())
				err("There are no SHUNs.");
			for (auto &row : rows)
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 by %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str()));
			return;
		}
		if (a[0] == '-') { add = false; a.erase(0, 1); }
		else if (a[0] == '+') a.erase(0, 1);
		if (a.empty()) { SendNeedParams(user, "SHUN", "Syntax: SHUN +<nick|ip> <reason> | SHUN -<nick|ip> | SHUN LIST"); return; }
		std::string ip = a;
		User *target = User::GetUser(a);
		if (target) {
			if (StaffRankOf(target) >= 2 && StaffRankOf(user) < 4) {
				err("The nick has protections enabled.");
				return;
			}
			ip = target->mHost;
		}
		if (DB::EscapeChar(ip) == true) { err("The GLINE contains non-valid characters."); return; }
		std::string sql;
		Oper oper;
		if (add) {
			std::string motivo;
			for (unsigned int i = 2; i < r.size(); i++)
				motivo += (i > 2 ? " " : "") + r[i];
			if (motivo.empty()) motivo = "Sin motivo";
			if (DB::EscapeChar(motivo) == true) { err("The GLINE contains non-valid characters."); return; }
			if (OperServ::IsShunned(ip) == true) { err("That IP is already shunned (SHUN)."); return; }
			sql = "INSERT INTO SHUN VALUES ('" + ip + "', '" + motivo + "', '" + user->mNickName + "');";
			if (DB::SQLiteNoReturn(sql) == false) { err("The record can not be inserted."); return; }
			for (auto &par : Users)
				if (par.second && par.second->is_local == true && par.second->bSentNick == true && par.second->mHost == ip && par.second->getMode('o') == false && Server::IsExceptMask(ip) == false)
					par.second->bShunned = true;
			DebugServ::say("SHUN", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SHUN" + DebugServ::C + " a la IP" + DebugServ::BLUE + " " + ip + DebugServ::C + ": " + motivo);
			oper.GlobOPs("Se ha insertado el SHUN a la IP " + ip + " por " + user->mNickName + ". Motivo: " + motivo);
		} else {
			if (OperServ::IsShunned(ip) == false) { err("There is no SHUN for that IP."); return; }
			sql = "DELETE FROM SHUN WHERE IP='" + ip + "';";
			if (DB::SQLiteNoReturn(sql) == false) { err("The record cannot be deleted."); return; }
			for (auto &par : Users)
				if (par.second && par.second->is_local == true && par.second->mHost == ip)
					par.second->bShunned = false;
			DebugServ::say("SHUN", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita el SHUN de la IP" + DebugServ::BLUE + " " + ip);
			oper.GlobOPs("Se ha quitado el SHUN de la IP " + ip + " por " + user->mNickName + ".");
		}
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Shun);
}
