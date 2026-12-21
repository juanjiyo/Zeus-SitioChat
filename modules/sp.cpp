/*
 * SpamServ para ZeusiRCd: comandos del servicio antispam de canales (/msg SpamServ ...).
 *
 * Portado a ZeusiRCd a partir de SpamServ de x3 (https://github.com/evilnet/x3, src/spamserv.c, spamserv.h y
 * spamserv.help, Copyright 2004 feigling; GNU General Public License v3 o posterior). La logica de deteccion esta
 * en src/spamserv.cpp.
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
*/

#include "ZeusiRCd.h"
#include "staffrank.h"
#include "helpfmt.h"
#include "debugserv.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "Config.h"
#include "spamserv.h"

#include <algorithm>
#include <functional>
#include <ctime>

using namespace std;

class CMD_SP : public Module
{
	public:
	CMD_SP() : Module("SP", 50, false) {};
	~CMD_SP() {};

	static std::string upper(std::string s) { std::transform(s.begin(), s.end(), s.begin(), ::toupper); return s; }
	static std::string lower(std::string s) { std::transform(s.begin(), s.end(), s.begin(), ::tolower); return s; }

	static std::string fecha(time_t t) {
		if (t <= 0) return "";
		char buf[64];
		struct tm tm;
		localtime_r(&t, &tm);
		strftime(buf, sizeof(buf), "%d/%m/%Y %H:%M:%S", &tm);
		return buf;
	}

	static const char *levelName(int n) {
		static const char *names[] = {"-", "VOP", "HOP", "AOP", "SOP", "FOUNDER"};
		return n >= 1 && n <= 5 ? names[n] : "?";
	}
	static bool parseLevel(const std::string &s, int &n) {
		const std::string u = upper(s);
		for (int i = 1; i <= 5; i++) if (u == levelName(i)) { n = i; return true; }
		if (u == "OWNER") { n = 5; return true; }
		if (s.size() == 1 && s[0] >= '1' && s[0] <= '5') { n = s[0] - '0'; return true; }
		return false;
	}
	static bool parseInt(const std::string &s, int lo, int hi, int &n) {
		if (s.empty() || s.size() > 4 || s.find_first_not_of("0123456789") != std::string::npos) return false;
		n = atoi(s.c_str());
		return n >= lo && n <= hi;
	}
	static bool parseBool(const std::string &s, bool &b) {
		const std::string u = upper(s);
		if (u == "1" || u == "ON" || u == "YES" || u == "SI") { b = true; return true; }
		if (u == "0" || u == "OFF" || u == "NO") { b = false; return true; }
		return false;
	}

	// Un ajuste de SET: nombre, como se lee y como se cambia
	struct Param {
		const char *name;
		std::function<std::string(const SpamServ::ChanCfg &)> get;
		// devuelve "" si todo va bien, o el msgid del error
		std::function<std::string(SpamServ::ChanCfg &, const std::string &, bool staff)> set;
	};

	static std::vector<Param> &params() {
		static std::vector<Param> p;
		if (!p.empty()) return p;
		auto lvl = [](const char *n, int SpamServ::ChanCfg::*m) {
			return Param{n,
				[m](const SpamServ::ChanCfg &c) { return std::to_string(c.*m) + " (" + levelName(c.*m) + ")"; },
				[m](SpamServ::ChanCfg &c, const std::string &v, bool) { int x; if (!parseLevel(v, x)) return std::string("The value is not valid."); c.*m = x; return std::string(); }};
		};
		auto scan = [](const char *n, unsigned bit) {
			return Param{n,
				[bit](const SpamServ::ChanCfg &c) { return std::string((c.flags & bit) ? "ON" : "OFF"); },
				[bit](SpamServ::ChanCfg &c, const std::string &v, bool) { bool b; if (!parseBool(v, b)) return std::string("The value is not valid."); if (b) c.flags |= bit; else c.flags &= ~bit; return std::string(); }};
		};
		auto react = [](const char *n, int idx) {
			return Param{n,
				[idx](const SpamServ::ChanCfg &c) { return std::to_string(SpamServ::ReactionNumber(c.info[idx])); },
				[idx](SpamServ::ChanCfg &c, const std::string &v, bool staff) {
					int x; if (!parseInt(v, 0, 4, x)) return std::string("The value is not valid.");
					if (x == 4 && !staff) return std::string("Only IRC operators can set the kill reaction.");
					c.info[idx] = SpamServ::ReactionLetter(x); return std::string(); }};
		};
		p.push_back(lvl("EXCEPTLEVEL", &SpamServ::ChanCfg::exceptlevel));
		p.push_back(lvl("EXCEPTADVLEVEL", &SpamServ::ChanCfg::exceptadvlevel));
		p.push_back(lvl("EXCEPTBADWORDLEVEL", &SpamServ::ChanCfg::exceptbadwordlevel));
		p.push_back(lvl("EXCEPTCAPSLEVEL", &SpamServ::ChanCfg::exceptcapslevel));
		p.push_back(lvl("EXCEPTFLOODLEVEL", &SpamServ::ChanCfg::exceptfloodlevel));
		p.push_back(lvl("EXCEPTSPAMLEVEL", &SpamServ::ChanCfg::exceptspamlevel));
		p.push_back(Param{"SPAMLIMIT",
			[](const SpamServ::ChanCfg &c) { const int n = c.info[0] >= 'a' && c.info[0] <= 'e' ? c.info[0] - 'a' : 1; return std::to_string(n) + " (" + std::to_string(SpamServ::SpamLimitValue(n)) + ")"; },
			[](SpamServ::ChanCfg &c, const std::string &v, bool) { int x; if (!parseInt(v, 0, 4, x)) return std::string("The value is not valid."); c.info[0] = (char) ('a' + x); return std::string(); }});
		p.push_back(react("BADREACTION", 3));
		p.push_back(react("CAPSREACTION", 4));
		p.push_back(react("ADVREACTION", 1));
		p.push_back(react("WARNREACTION", 2));
		p.push_back(scan("ADVSCAN", SpamServ::CHAN_ADV_SCAN));
		p.push_back(scan("CAPSSCAN", SpamServ::CHAN_CAPSSCAN));
		p.push_back(scan("SPAMSCAN", SpamServ::CHAN_SPAMSCAN));
		p.push_back(scan("BADWORDSCAN", SpamServ::CHAN_BADWORDSCAN));
		p.push_back(scan("CHANFLOODSCAN", SpamServ::CHAN_CHANFLOODSCAN));
		p.push_back(scan("JOINFLOODSCAN", SpamServ::CHAN_JOINFLOOD));
		p.push_back(Param{"CAPSMIN",
			[](const SpamServ::ChanCfg &c) { return std::to_string(c.capsmin); },
			[](SpamServ::ChanCfg &c, const std::string &v, bool) { int x; if (!parseInt(v, 1, 400, x)) return std::string("The value is not valid."); c.capsmin = x; return std::string(); }});
		p.push_back(Param{"CAPSPERCENT",
			[](const SpamServ::ChanCfg &c) { return std::to_string(c.capspercent); },
			[](SpamServ::ChanCfg &c, const std::string &v, bool) { int x; if (!parseInt(v, 1, 100, x)) return std::string("The value is not valid."); c.capspercent = x; return std::string(); }});
		return p;
	}

	// Ayuda de cada comando: descripcion y sintaxis
	struct Topic { const char *cmd; const char *desc; const char *usage; int rank; };
	static const std::vector<Topic> &topics() {
		static const std::vector<Topic> t = {
			{"REGISTER", "Activa SpamServ en un canal registrado en CHaN y que no esté suspendido. Solo la red puede registrar canales.", "register <#canal>", 1},
			{"UNREGISTER", "Quita SpamServ de un canal. Si no eres del staff de la red, añade CONFIRM al final para confirmarlo.", "unregister <#canal> [CONFIRM]", 0},
			{"STATUS", "Información general de SpamServ. Un IRCop puede añadir MEMORY (uso de memoria) o CHANNELS (canales registrados). Con un canal, muestra su configuración.", "status [#canal|MEMORY|CHANNELS]", 0},
			{"ADDBADWORD", "Sin palabra, lista las palabras prohibidas del canal; con palabra, la añade. Si una frase contiene una palabra prohibida, el usuario recibe un aviso y, si reincide, el castigo de BADREACTION. Una frase que contenga una EXCEPCIÓN no se castiga.", "addbadword <#canal> [palabra]", 0},
			{"DELBADWORD", "Sin palabra, lista las palabras prohibidas; con palabra, la quita.", "delbadword <#canal> [palabra]", 0},
			{"ADDEXCEPTION", "Sin palabra, lista las excepciones del canal; con palabra, la añade. Si una frase contiene una excepción, SpamServ no castiga esa frase aunque lleve publicidad o palabras prohibidas. Ejemplo: con la excepción \"midominio.org\", \"www.midominio.org/normas\" no se castiga.", "addexception <#canal> [palabra]", 0},
			{"DELEXCEPTION", "Sin palabra, lista las excepciones; con palabra, la quita.", "delexception <#canal> [palabra]", 0},
			{"ADDTRUST", "Añade una cuenta a la lista de confianza del canal: SpamServ no la comprueba en ese canal. Puedes usar un nick registrado o *cuenta.", "addtrust <nick|*cuenta> <#canal>", 0},
			{"DELTRUST", "Quita una cuenta de la lista de confianza del canal.", "deltrust <nick|*cuenta> <#canal>", 0},
			{"LISTTRUST", "Lista las cuentas de confianza de un canal, o las globales con GLOBAL.", "listtrust <#canal|global>", 0},
			{"OADDTRUST", "Añade una cuenta de confianza en un canal o en toda la red (global).", "oaddtrust <nick|*cuenta> <#canal|global>", 2},
			{"ODELTRUST", "Quita una cuenta de confianza de un canal o de la lista global.", "odeltrust <nick|*cuenta> <#canal|global>", 2},
			{"SET", "Cambia ajustes de SpamServ en un canal. Sin parámetros muestra todos. Solo el fundador y los SOP del canal pueden cambiarlos.\n"
				"EXCEPTLEVEL: desde este nivel de acceso (1 VOP .. 5 FUNDADOR, o su nombre) no se comprueba nada.\n"
				"EXCEPTADVLEVEL, EXCEPTBADWORDLEVEL, EXCEPTCAPSLEVEL, EXCEPTFLOODLEVEL, EXCEPTSPAMLEVEL: lo mismo, solo para ese tipo.\n"
				"SPAMLIMIT 0-4: mensajes iguales permitidos (2 a 6).\n"
				"BADREACTION, CAPSREACTION, ADVREACTION, WARNREACTION 0-4: castigo tras el aviso. 0 expulsar, 1 expulsar y banear, 2 ban corto (15 min), 3 ban largo (1 hora), 4 kill (solo IRCops).\n"
				"ADVSCAN, CAPSSCAN, SPAMSCAN, BADWORDSCAN, CHANFLOODSCAN, JOINFLOODSCAN 0/1: activa o desactiva cada detección.\n"
				"CAPSMIN: mínimo de mayúsculas. CAPSPERCENT: porcentaje mínimo de la línea.", "set <#canal> [parámetro [valor]]", 0},
		};
		return t;
	}

	static void giveHelp(User *user, const std::string &svc, std::vector<std::string> &split) {
		if (split.size() > 1) {
			const std::string t = upper(split[1]);
			for (const auto &x : topics())
				if (t == x.cmd) {
					if (x.rank > 0 && HelpRankDenied(user, svc, x.rank)) return;
					// el texto de SET lleva varias lineas
					const std::string d = x.desc;
					size_t nl = d.find('\n');
					if (nl == std::string::npos) { SendHelpTopic(user, svc, x.cmd, d, x.usage); return; }
					SendHelpTopic(user, svc, x.cmd, d.substr(0, nl), x.usage);
					const std::string head = ":" + svc + " NOTICE " + user->mNickName + " :";
					size_t pos = nl + 1, end;
					while (pos < d.size()) {
						end = d.find('\n', pos);
						if (end == std::string::npos) end = d.size();
						user->deliver(head + d.substr(pos, end - pos));
						pos = end + 1;
					}
					return;
				}
			user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
			return;
		}
		SendHelpBlock(user, svc, "sp",
			{"SpamServ protege tu canal del spam, el flood, la publicidad no deseada, las palabras prohibidas y el abuso de mayúsculas.",
			 "Primero avisa; si el usuario reincide, lo castiga como hayas elegido (expulsar, banear). Cada canal lo configura su dueño con SET."},
			{{"Comandos:", {{"ADDBADWORD", "Añade o lista palabras prohibidas."}, {"DELBADWORD", "Quita una palabra prohibida."}, {"ADDEXCEPTION", "Añade o lista excepciones."}, {"DELEXCEPTION", "Quita una excepción."},
			                {"ADDTRUST", "Añade una cuenta de confianza al canal."}, {"DELTRUST", "Quita una cuenta de confianza."}, {"LISTTRUST", "Lista las cuentas de confianza."},
			                {"SET", "Cambia los ajustes del canal."}, {"STATUS", "Información de SpamServ."}, {"UNREGISTER", "Quita SpamServ de un canal."}}},
			 {"Comandos para PREOPER:", {{"REGISTER", "Activa SpamServ en un canal."}}},
			 {"Comandos para OPER:", {{"OADDTRUST", "Cuenta de confianza global o de cualquier canal."}, {"ODELTRUST", "Quita una cuenta de confianza global."}}}},
			{"Para activar SpamServ en tu canal pide a un IRCop que lo registre: el canal debe estar registrado en CHaN."});
	}

	virtual void command(User *user, std::string message) override {
		message = message.substr(message.find_first_of(" \t") + 1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (split.size() == 0)
			return;

		const std::string svc = SpamServ::Svc();
		auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
		auto tr = [&](const char *k) { return Utils::make_string(user->mLang, k); };
		auto syntax = [&](const char *usage) { aviso(Utils::make_string(user->mLang, "Syntax: %s", usage)); };
		auto anuncia = [&](const std::string &t) { DebugServ::say("SPAMSERV", DebugServ::BLUE + t); };

		std::string cmd = upper(split[0]);
		if (cmd == "AYUDA") cmd = "HELP";
		if (cmd != "HELP")
			DebugServ::say("SPAMSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " " + svc.substr(0, svc.find('!')) + " " + DebugServ::RED + cmd);
		if (UnknownCommand(user, svc, cmd, {"ADDBADWORD","ADDEXCEPTION","ADDTRUST","DELBADWORD","DELEXCEPTION","DELTRUST","HELP","LISTTRUST","ODELTRUST","OADDTRUST","REGISTER","SET","STATUS","UNREGISTER"})) return;

		if (cmd == "HELP") { giveHelp(user, svc, split); return; }

		const int rango = StaffRankOf(user);
		const bool lectura = (cmd == "STATUS");
		if (lectura == false && (Server::HUBExiste() == false || user->getMode('r') == false)) {
			aviso(tr(Server::HUBExiste() == false ? "The HUB doesnt exists, DBs are in read-only mode." : "To make this action, you need identify first."));
			return;
		}

		// ---- STATUS ----
		if (cmd == "STATUS") {
			const std::string arg = split.size() > 1 ? upper(split[1]) : "";
			if (arg == "MEMORY" || arg == "CHANNELS") {
				if (rango < 1) { aviso(tr("You do not have enough access.")); return; }
				if (arg == "MEMORY") {
					const SpamServ::Stats s = SpamServ::GetStats();
					aviso(Utils::make_string(user->mLang, "Users followed: %d", (int) s.users));
					aviso(Utils::make_string(user->mLang, "Recently killed hosts remembered: %d", (int) s.killed));
					aviso(Utils::make_string(user->mLang, "Channels in memory: %d", (int) s.channels));
				} else {
					int n = 0;
					aviso(tr("Channels protected by SpamServ:"));
					for (const auto &c : SpamServ::RegisteredChannels()) { aviso("    " + c); n++; }
					aviso(Utils::make_string(user->mLang, "End of list. %d channels.", n));
				}
				return;
			}
			if (!arg.empty() && arg[0] == '#') {
				SpamServ::ChanCfg c;
				if (!SpamServ::GetChan(split[1], c)) { aviso(Utils::make_string(user->mLang, "The channel %s is not registered with SpamServ.", split[1].c_str())); return; }
				aviso(Utils::make_string(user->mLang, "SpamServ protects %s.", c.name.c_str()));
				if (c.suspended()) aviso(tr("SpamServ is suspended in this channel."));
				aviso(Utils::make_string(user->mLang, "Registered by %s on %s.", c.registered_by.c_str(), fecha(c.registered).c_str()));
				return;
			}
			aviso(Utils::make_string(user->mLang, "SpamServ is protecting %d channels.", (int) SpamServ::RegisteredChannels().size()));
			aviso(tr("Type HELP for the list of commands."));
			return;
		}

		// ---- Comandos de canal: el canal es siempre el primer parametro (o el segundo en ADDTRUST/DELTRUST/OADDTRUST/ODELTRUST) ----
		const bool trustCmd = (cmd == "ADDTRUST" || cmd == "DELTRUST" || cmd == "OADDTRUST" || cmd == "ODELTRUST");
		const bool oper = (cmd == "OADDTRUST" || cmd == "ODELTRUST");
		if (cmd == "LISTTRUST") {
			if (split.size() != 2) { syntax("LISTTRUST <#channel|global>"); return; }
			const std::string ch = lower(split[1]);
			if (ch == "global" ? rango < 1 : (ch[0] != '#' || (rango < 1 && ChanServ::UserAccess(user, split[1]) < 4))) { aviso(tr("You do not have enough access.")); return; }
			int n = 0;
			aviso(Utils::make_string(user->mLang, "Trusted accounts of %s:", ch.c_str()));
			for (const auto &t : SpamServ::ListTrust(ch)) { aviso("    " + t.account + " (" + t.issuer + ", " + fecha(t.issued) + ")"); n++; }
			aviso(n == 0 ? tr("The list is empty.") : Utils::make_string(user->mLang, "End of list. %d accounts.", n));
			return;
		}
		if (trustCmd) {
			if (oper ? rango < 2 : false) { aviso(tr("You do not have enough access.")); return; }
			if (split.size() != 3) { syntax(cmd == "ADDTRUST" ? "ADDTRUST <nick|*account> <#channel>" : cmd == "DELTRUST" ? "DELTRUST <nick|*account> <#channel>" : cmd == "OADDTRUST" ? "OADDTRUST <nick|*account> <#channel|global>" : "ODELTRUST <nick|*account> <#channel|global>"); return; }
			std::string account = split[1];
			if (!account.empty() && account[0] == '*') account.erase(0, 1);
			else if (NickServ::IsRegistered(account) == false) { aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", account.c_str())); return; }
			if (account.empty() || Utils::checknick(account) == false || DB::EscapeChar(account) == true) { aviso(tr("The value is not valid.")); return; }
			const std::string ch = lower(split[2]) == "global" ? std::string("global") : split[2];
			if (ch == "global" ? !oper : false) { aviso(tr("You do not have enough access.")); return; }
			if (ch != "global" && (ch[0] != '#' || !SpamServ::IsRegistered(ch))) { aviso(Utils::make_string(user->mLang, "The channel %s is not registered with SpamServ.", split[2].c_str())); return; }
			if (!oper && rango < 1 && ChanServ::UserAccess(user, ch) < 4) { aviso(tr("You do not have enough access.")); return; }
			const bool add = (cmd == "ADDTRUST" || cmd == "OADDTRUST");
			const bool ok = add ? SpamServ::AddTrust(account, ch, user->mNickName) : SpamServ::DelTrust(account, ch);
			if (!ok) { aviso(Utils::make_string(user->mLang, add ? "%s is already trusted in %s." : "%s is not trusted in %s.", account.c_str(), ch.c_str())); return; }
			anuncia(user->mNickName + (add ? " añade " : " quita ") + account + (add ? " a la lista de confianza de " : " de la lista de confianza de ") + ch);
			aviso(Utils::make_string(user->mLang, add ? "%s is now trusted in %s." : "%s is no longer trusted in %s.", account.c_str(), ch.c_str()));
			return;
		}

		// A partir de aqui, split[1] es el canal
		if (split.size() < 2 || split[1].empty() || split[1][0] != '#') {
			syntax(cmd == "REGISTER" ? "REGISTER <#channel>" : cmd == "UNREGISTER" ? "UNREGISTER <#channel> [CONFIRM]" : cmd == "SET" ? "SET <#channel> [<parameter> [setting]]" :
			       (cmd == "ADDBADWORD" || cmd == "DELBADWORD") ? "ADDBADWORD|DELBADWORD <#channel> [word]" : "ADDEXCEPTION|DELEXCEPTION <#channel> [word]");
			return;
		}
		const std::string canal = split[1];
		if (DB::EscapeChar(canal) == true || canal.size() > 64) { aviso(tr("The value is not valid.")); return; }

		if (cmd == "REGISTER") {
			if (rango < 1) { aviso(tr("You do not have enough access.")); return; }
			if (ChanServ::IsRegistered(canal) == false) { aviso(Utils::make_string(user->mLang, "The channel %s is not registered with ChanServ.", canal.c_str())); return; }
			if (ChanServ::IsSuspended(canal) == true) { aviso(Utils::make_string(user->mLang, "The channel %s is suspended.", canal.c_str())); return; }
			if (SpamServ::IsRegistered(canal) == true) { aviso(Utils::make_string(user->mLang, "The channel %s is already registered with SpamServ.", canal.c_str())); return; }
			if (SpamServ::Register(canal, user->mNickName) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + " registra " + canal + " en SpamServ");
			Oper op;
			op.GlobOPs(Utils::make_string("", "The channel %s has been registered with SpamServ by %s.", canal.c_str(), user->mNickName.c_str()));
			aviso(Utils::make_string(user->mLang, "The channel %s is now protected by SpamServ.", canal.c_str()));
			return;
		}

		SpamServ::ChanCfg cfg;
		if (!SpamServ::GetChan(canal, cfg)) { aviso(Utils::make_string(user->mLang, "The channel %s is not registered with SpamServ.", canal.c_str())); return; }
		const int acceso = rango >= 1 ? 5 : ChanServ::UserAccess(user, canal);

		if (cmd == "UNREGISTER") {
			const bool fundador = ChanServ::IsFounder(user->mNickName, canal);
			if (rango < 1 && !fundador) { aviso(tr("You do not have enough access.")); return; }
			if (rango < 1 && (split.size() < 3 || upper(split[2]) != "CONFIRM")) {
				aviso(Utils::make_string(user->mLang, "To confirm, type: UNREGISTER %s CONFIRM", canal.c_str()));
				return;
			}
			if (SpamServ::Unregister(canal) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + " quita SpamServ de " + canal);
			aviso(Utils::make_string(user->mLang, "The channel %s is no longer protected by SpamServ.", canal.c_str()));
			return;
		}

		if (acceso < 4) { aviso(tr("You do not have enough access.")); return; }

		if (cmd == "SET") {
			if (split.size() == 2) {
				aviso(Utils::make_string(user->mLang, "Settings of %s:", canal.c_str()));
				for (auto &p : params()) aviso("    " + std::string(p.name) + ": " + p.get(cfg));
				return;
			}
			std::string name = upper(split[2]);
			if (name == "BADSCAN") name = "BADWORDSCAN";
			for (auto &p : params()) {
				if (name != p.name) continue;
				if (split.size() == 3) { aviso(std::string(p.name) + ": " + p.get(cfg)); return; }
				const std::string err = p.set(cfg, split[3], rango >= 1);
				if (!err.empty()) { aviso(tr(err.c_str())); return; }
				if (SpamServ::Save(cfg) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
				anuncia(user->mNickName + " cambia " + p.name + " de " + canal + " a " + split[3]);
				aviso(Utils::make_string(user->mLang, "%s of %s is now %s.", p.name, canal.c_str(), p.get(cfg).c_str()));
				return;
			}
			aviso(Utils::make_string(user->mLang, "Unknown setting %s.", split[2].c_str()));
			return;
		}

		// ADDBADWORD / DELBADWORD / ADDEXCEPTION / DELEXCEPTION
		const bool bad = (cmd == "ADDBADWORD" || cmd == "DELBADWORD");
		const bool add = (cmd == "ADDBADWORD" || cmd == "ADDEXCEPTION");
		const std::string kind = bad ? "bad" : "exc";
		if (split.size() == 2) {
			const std::vector<std::string> &lista = bad ? cfg.badwords : cfg.exceptions;
			aviso(Utils::make_string(user->mLang, bad ? "Badword list of %s:" : "Exception list of %s:", canal.c_str()));
			for (const auto &w : lista) aviso("    " + w);
			aviso(lista.empty() ? tr("The list is empty.") : Utils::make_string(user->mLang, "End of list. %d words.", (int) lista.size()));
			return;
		}
		std::string palabra;
		for (size_t i = 2; i < split.size(); i++) palabra += (i > 2 ? " " : "") + split[i];
		palabra = lower(palabra);
		const int minl = 2, maxl = 50;
		if (!SpamServ::SafeText(palabra) || (int) palabra.size() < minl || (int) palabra.size() > maxl) {
			aviso(Utils::make_string(user->mLang, "The word is not valid: use between %d and %d characters, without quotes.", minl, maxl));
			return;
		}
		const std::vector<std::string> &lista = bad ? cfg.badwords : cfg.exceptions;
		if (add) {
			if (lista.size() >= 100) { aviso(Utils::make_string(user->mLang, "The list is full (%d words).", 100)); return; }
			if (std::find(lista.begin(), lista.end(), palabra) != lista.end()) { aviso(Utils::make_string(user->mLang, "The word %s is already in the list.", palabra.c_str())); return; }
			if (SpamServ::AddWord(canal, kind, palabra) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + (bad ? " añade la palabra prohibida " : " añade la excepción ") + palabra + " en " + canal);
			aviso(Utils::make_string(user->mLang, "The word %s has been added.", palabra.c_str()));
		} else {
			if (std::find(lista.begin(), lista.end(), palabra) == lista.end()) { aviso(Utils::make_string(user->mLang, "The word %s is not in the list.", palabra.c_str())); return; }
			if (SpamServ::DelWord(canal, kind, palabra) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + (bad ? " quita la palabra prohibida " : " quita la excepción ") + palabra + " de " + canal);
			aviso(Utils::make_string(user->mLang, "The word %s has been deleted.", palabra.c_str()));
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_SP);
}
