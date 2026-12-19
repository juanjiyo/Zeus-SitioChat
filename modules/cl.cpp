/*
 * CLoNeS para ZeusiRCd: ilines (permiso de clones extra), permanentes o temporales.
 * La iline es de un nick registrado y sigue al nick: cuando se identifica desde otra IP, la iline
 * pasa a esa IP. Los datos van en la tabla EXCEPTIONS (OPTION='clon') y el limite lo aplica
 * Server::CheckClone.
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
#include "clones.h"
#include "mail.h"
#include "smtp.h"
#include "mailhtml.h"

#include <algorithm>
#include <ctime>

using namespace std;

class CMD_CL : public Module
{
	public:
	CMD_CL() : Module("CL", 50, false) {};
	~CMD_CL() {};

	static std::string fecha(time_t t) {
		if (t == 0)
			return "";
		char buf[64];
		struct tm tm;
		localtime_r(&t, &tm);
		strftime(buf, sizeof(buf), "%d/%m/%Y %H:%M:%S", &tm);
		return buf;
	}

	static std::string opt(const char *k) {
		YAML::Node n = config["mail"];
		return (n && n[k]) ? n[k].as<std::string>("") : "";
	}

	// Avisa por correo al dueño de la iline de que se le ha concedido (o cambiado). Devuelve el texto para el IRCop.
	static std::string AvisarPorCorreo(User *staff, const Clones::Entry &e, bool cambio) {
		const std::string &lang = staff->mLang;
		const std::string &nick = e.nick;
		if (Mail::Enabled() == false)
			return Utils::make_string(lang, "The mail service is not configured, so no e-mail has been sent.");
		if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true || NickServ::IsRegistered(nick) == false)
			return Utils::make_string(lang, "The nick %s is not registered.", nick.c_str());
		const std::string email = DB::SQLiteReturnString("SELECT EMAIL FROM NICKS WHERE NICKNAME='" + nick + "';");
		if (Smtp::ValidAddress(email) == false)
			return Utils::make_string(lang, "The nick %s has no valid e-mail address.", nick.c_str());
		const std::string red = config["network"].as<std::string>();
		char fx[80] = "";
		if (e.expires != 0) {
			struct tm tm; time_t t = e.expires; localtime_r(&t, &tm);
			strftime(fx, sizeof(fx), "%d/%m/%Y %H:%M:%S %Z", &tm);
		}
		const std::string linea1 = cambio
			? Utils::make_string(lang, "The iline (permit for extra connections) of your nick %s has been updated: limit of %d clones.", nick.c_str(), e.clones)
			: Utils::make_string(lang, "An iline (permit for extra connections) has been granted to your nick %s, with a limit of %d clones. It applies to the IP you connect from, once you identify to your nick.", nick.c_str(), e.clones);
		const std::string linea2 = e.expires == 0 ? Utils::make_string(lang, "This permit does not expire.")
		                                          : Utils::make_string(lang, "This permit expires on %s.", fx);
		const std::string normas = Utils::make_string(lang, "Any breach of the network rules will mean losing the service without prior notice.");
		const std::string canal = opt("help_channel"), web = opt("web"), reglas = opt("rules_url"), priv = opt("privacy_url");
		const std::string asunto = cambio ? Utils::make_string(lang, "[%s] Your iline has been updated, nick %s", red.c_str(), nick.c_str())
		                                  : Utils::make_string(lang, "[%s] Clones granted for the nick %s", red.c_str(), nick.c_str());
		const std::string nl = "\r\n";
		std::string txt = Utils::make_string(lang, "Hello %s,", nick.c_str()) + nl + nl + linea1 + nl + linea2 + nl + nl + normas + nl;
		std::string html = HtmlInicio() + HtmlP(HtmlEsc(Utils::make_string(lang, "Hello %s,", nick.c_str()))) + HtmlP(HtmlEsc(linea1))
			+ HtmlCaja(HtmlEsc(Utils::make_string(lang, "Nick: %s", nick.c_str())) + "<br>" + HtmlEsc(Utils::make_string(lang, "Clones: %d", e.clones)) + "<br>"
				+ HtmlEsc(e.expires == 0 ? Utils::make_string(lang, "Expiration: %s", Utils::make_string(lang, "Permanent").c_str()) : Utils::make_string(lang, "Expiration: %s", fx)))
			+ HtmlP(HtmlEsc(normas)) + HtmlRaya();
		auto extra = [&](const std::string &t, const std::string &url) {
			if (url.rfind("http", 0) != 0) return;
			txt += nl + t + " " + url + nl;
			html += HtmlP(HtmlEsc(t) + " " + HtmlEnlace(url), true);
		};
		if (canal.empty() == false) {
			const std::string t = Utils::make_string(lang, "If you have any questions, you can join the channel %s, where one of our operators will help you.", canal.c_str());
			txt += nl + t + nl; html += HtmlP(HtmlEsc(t), true);
		}
		extra(Utils::make_string(lang, "Terms of use of the network:"), reglas);
		extra(Utils::make_string(lang, "Privacy policy:"), priv);
		extra(Utils::make_string(lang, "More information on our website:"), web);
		const std::string pie = Utils::make_string(lang, "Please do not reply. This is an automatic message.") + nl + Utils::make_string(lang, "The %s Team", red.c_str());
		txt += nl + "-- " + nl + pie + nl;
		html += HtmlP(HtmlEsc(Utils::make_string(lang, "Please do not reply. This is an automatic message.")), true) + HtmlP(HtmlEsc(Utils::make_string(lang, "The %s Team", red.c_str())), true) + "</div>\r\n";
		if (Mail::Queue(email, asunto, txt, nullptr, html) == false)
			return Utils::make_string(lang, "The mail queue is full or the address is not valid. Try again later.");
		return Utils::make_string(lang, "An e-mail is being sent to the nick %s.", nick.c_str());
	}

	virtual void command(User *user, std::string message) override {
		message = message.substr(message.find_first_of(" \t") + 1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (split.size() == 0)
			return;

		const std::string svc = Clones::Svc();
		auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
		auto tr = [&](const char *k) { return Utils::make_string(user->mLang, k); };

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
		if (cmd == "AYUDA") cmd = "HELP";
		if (cmd != "HELP")
			DebugServ::say("CLONES", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " " + svc + " " + DebugServ::RED + cmd);
		if (UnknownCommand(user, svc, cmd, {"ADD","DEL","EDIT","HELP","INFO","LIST","PERM","RENEW"})) return;

		if (cmd == "HELP") {
			if (split.size() > 1) {
				std::string t = split[1];
				std::transform(t.begin(), t.end(), t.begin(), ::toupper);
				if (t != "INFO" && HelpRankDenied(user, svc, t == "LIST" ? 1 : 2))
					return;
				if (t == "PERM")
					SendHelpTopic(user, svc, "PERM", "Crea una iline permanente para un nick registrado: podrá tener N clones desde la IP en la que se identifique. La IP es opcional; si no la pones, se toma la del nick cuando está conectado e identificado, o la primera vez que se identifique. Se avisa por correo al nick.", "perm <nick> <N> [IP]");
				else if (t == "ADD")
					SendHelpTopic(user, svc, "ADD", "Crea una iline temporal para un nick registrado, que caduca sola. El tiempo se da en días (30d), meses (6m) o años (1y). Se avisa por correo al nick.", "add <nick> <N> <tiempo> [IP]");
				else if (t == "RENEW")
					SendHelpTopic(user, svc, "RENEW", "Renueva la caducidad de una iline y la deja como temporal. Mantiene el número de clones. Admite un nick o una IP.", "renew <nick|IP> <tiempo>");
				else if (t == "EDIT")
					SendHelpTopic(user, svc, "EDIT", "Cambia el número de clones y la caducidad de una iline. Admite un nick o una IP.", "edit <nick|IP> <N> <tiempo>");
				else if (t == "DEL")
					SendHelpTopic(user, svc, "DEL", "Elimina una iline. Admite un nick o una IP.", "del <nick|IP>");
				else if (t == "INFO")
					SendHelpTopic(user, svc, "INFO", StaffRankOf(user) >= 1 ? "Muestra la información de una iline. Sin argumentos, la de tu nick." : "Muestra la información de la iline de tu nick (debes estar identificado).", StaffRankOf(user) >= 1 ? "info [nick|IP]" : "info");
				else if (t == "LIST")
					SendHelpTopic(user, svc, "LIST", "Lista las ilines activas, o las que coinciden con el patrón (nick o IP).", "list [patrón]");
				else
					aviso(tr("There is no help for that command."));
				return;
			}
			SendHelpBlock(user, svc, "cl",
				{"CLoNeS gestiona las ilines: el límite de conexiones por IP de un nick registrado, que sustituye al límite normal (" + config["clones"].as<std::string>() + " por IP).",
				 "La iline sigue al nick: cuando se identifica desde otra IP, el permiso pasa a esa IP."},
				{{"Comandos:", {{"INFO", "Información de la iline de tu nick."}}},
				 {"Comandos para PREOPER:", {{"LIST", "Lista las ilines activas."}}},
				 {"Comandos para OPER:", {{"PERM", "Iline permanente (N clones)."}, {"ADD", "Iline temporal (tiempo: 30d, 6m, 1y)."}, {"RENEW", "Renueva la caducidad."}, {"EDIT", "Cambia clones y caducidad."}, {"DEL", "Elimina una iline."}}}},
				{});
			return;
		}

		const int rango = StaffRankOf(user);
		const bool lectura = (cmd == "INFO" || cmd == "LIST");
		if (rango < (cmd == "INFO" ? 0 : (lectura ? 1 : 2))) {
			aviso(tr("You do not have enough access."));
			return;
		}
		if (lectura == false && (Server::HUBExiste() == false || user->getMode('r') == false)) {
			aviso(tr(Server::HUBExiste() == false ? "The HUB doesnt exists, DBs are in read-only mode." : "To make this action, you need identify first."));
			return;
		}

		auto numero = [&](const std::string &s, int &n) {
			if (s.empty() || s.size() > 4 || s.find_first_not_of("0123456789") != std::string::npos || atoi(s.c_str()) < 1) {
				aviso(tr("The number of clones is not valid."));
				return false;
			}
			n = atoi(s.c_str());
			return true;
		};
		auto tiempo = [&](const std::string &s, time_t &hasta) {
			time_t seg;
			if (Clones::ParseDuration(s, seg) == false) { aviso(tr("The time is not valid. Use: 30d, 6m, 1y")); return false; }
			hasta = time(0) + seg;
			return true;
		};
		auto anuncia = [&](const std::string &t) { DebugServ::say("CLONES", DebugServ::BLUE + t); };
		auto etiqueta = [&](const Clones::Entry &x) { return x.nick.empty() ? x.ip : x.nick; };
		auto noexiste = [&](const std::string &t) { aviso(Utils::make_string(user->mLang, "There is no iline for %s.", t.c_str())); };

		if (cmd == "ADD" || cmd == "PERM") {
			const bool perm = cmd == "PERM";
			const size_t base = perm ? 3u : 4u;
			if (split.size() != base && split.size() != base + 1) { aviso(tr(perm ? "Syntax: PERM <nick> <clones> [IP]" : "Syntax: ADD <nick> <clones> <time> [IP]")); return; }
			Clones::Entry e;
			e.nick = split[1];
			if (Utils::checknick(e.nick) == false || DB::EscapeChar(e.nick) == true || NickServ::IsRegistered(e.nick) == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", e.nick.c_str()));
				return;
			}
			if (numero(split[2], e.clones) == false)
				return;
			if (split.size() == base + 1) {
				e.ip = split[base];
				if (Clones::ValidIP(e.ip) == false) { aviso(tr("The IP is not valid.")); return; }
			} else if (User::FindUser(e.nick) == true) {
				// Si el nick esta conectado e identificado, se toma su IP actual
				User *u = User::GetUser(e.nick);
				if (u && u->getMode('r') == true && Clones::ValidIP(u->mHost) && u->mHost != "127.0.0.1" && u->mHost != "::1")
					e.ip = u->mHost;
			}
			e.author = user->mNickName;
			e.created = time(0);
			e.type = perm ? "perm" : "temp";
			if (perm == false && tiempo(split[3], e.expires) == false)
				return;
			Clones::Entry previa;
			if (Clones::FindNick(e.nick, previa)) {
				aviso(Utils::make_string(user->mLang, "The nick %s already has an iline. Use EDIT to change it or DEL to remove it first.", previa.nick.c_str()));
				return;
			}
			if (Clones::Save(e) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + " añadió iline " + (perm ? "PERM " : "TEMP ") + e.nick + (e.ip.empty() ? "" : " (" + e.ip + ")") + " (" + std::to_string(e.clones) + " clones)");
			aviso(Utils::make_string(user->mLang, "Iline %s added for %s (%d clones).", perm ? "PERM" : "TEMP", e.nick.c_str(), e.clones));
			aviso(AvisarPorCorreo(user, e, false));
		} else if (cmd == "RENEW" || cmd == "EDIT") {
			const bool edit = cmd == "EDIT";
			if (split.size() != (edit ? 4u : 3u)) { aviso(tr(edit ? "Syntax: EDIT <nick|IP> <clones> <time>" : "Syntax: RENEW <nick|IP> <time>")); return; }
			Clones::Entry e;
			if (Clones::Find(split[1], e) == false) { noexiste(split[1]); return; }
			if (edit && numero(split[2], e.clones) == false)
				return;
			if (tiempo(split[edit ? 3 : 2], e.expires) == false)
				return;
			e.type = "temp";
			e.author = user->mNickName;
			if (Clones::Save(e) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + (edit ? " editó " : " renovó ") + etiqueta(e) + " (" + std::to_string(e.clones) + " clones) hasta " + fecha(e.expires));
			aviso(edit ? Utils::make_string(user->mLang, "Iline for %s edited (%d clones, until %s).", etiqueta(e).c_str(), e.clones, fecha(e.expires).c_str())
			           : Utils::make_string(user->mLang, "Iline for %s renewed until %s.", etiqueta(e).c_str(), fecha(e.expires).c_str()));
			if (e.nick.empty() == false)
				aviso(AvisarPorCorreo(user, e, true));
		} else if (cmd == "DEL") {
			if (split.size() != 2) { aviso(tr("Syntax: DEL <nick|IP>")); return; }
			Clones::Entry e;
			if (Clones::Find(split[1], e) == false) { noexiste(split[1]); return; }
			if (Clones::Delete(e) == false) { aviso(tr("The change cannot be made. Contact with an iRCop.")); return; }
			anuncia(user->mNickName + " eliminó la iline de " + etiqueta(e));
			aviso(Utils::make_string(user->mLang, "Iline for %s deleted.", etiqueta(e).c_str()));
		} else if (cmd == "INFO") {
			Clones::Entry e;
			// Cada nick es independiente: quien no es IRCop solo puede usar INFO a secas (la iline de su nick, estando identificado).
			// Consultar un nick o una IP concretos es cosa de IRCops.
			if (rango < 1) {
				if (user->getMode('r') == false) { aviso(tr("To make this action, you need identify first.")); return; }
				if (split.size() >= 2) { aviso(tr("You do not have enough access.")); return; }
			}
			const std::string objetivo = split.size() >= 2 ? split[1] : user->mNickName;
			if (Clones::Find(objetivo, e) == false) {
				// Un IRCop sin argumentos y sin iline de su nick: miro si su IP tiene una iline antigua por IP
				if (rango < 1 || split.size() >= 2 || Clones::FindIP(user->mHost, e) == false) { noexiste(objetivo); return; }
			}
			// INFO a secas (tu propio nick): datos basicos. INFO <nick|IP> (solo IRCops): todos los datos disponibles.
			const bool completo = split.size() >= 2;
			unsigned int ahora = 0;
			if (completo && e.ip.empty() == false)
				for (auto &par : Users)
					if (par.second && par.second->mHost == e.ip) ahora++;
			aviso(tr("Iline information:"));
			if (completo && e.nick.empty() == false)
				aviso(Utils::make_string(user->mLang, "Nick: %s", e.nick.c_str()));
			aviso(Utils::make_string(user->mLang, "IP: %s", e.ip.empty() ? tr("(not yet known)").c_str() : e.ip.c_str()));
			aviso(Utils::make_string(user->mLang, "Clones: %d", e.clones));
			if (completo)
				aviso(Utils::make_string(user->mLang, "Connected now: %d", (int) ahora));
			aviso(Utils::make_string(user->mLang, "Expiration: %s", e.expires == 0 ? tr("Permanent").c_str() : fecha(e.expires).c_str()));
			if (completo)
				aviso(Utils::make_string(user->mLang, "Created by: %s", e.author.c_str()));
			aviso(tr("End of the information."));
		} else if (cmd == "LIST") {
			const std::string pat = split.size() > 1 ? split[1] : "*";
			int n = 0;
			aviso(tr("List of active ilines:"));
			for (auto &e : Clones::List()) {
				if (Utils::Match(pat.c_str(), e.ip.c_str()) != 1 && Utils::Match(pat.c_str(), e.nick.c_str()) != 1)
					continue;
				aviso("    " + (e.nick.empty() ? e.ip : e.nick + " (" + (e.ip.empty() ? tr("(not yet known)") : e.ip) + ")") + " -> " + std::to_string(e.clones) + " (" + (e.expires == 0 ? "PERM" : "TEMP " + fecha(e.expires)) + ")");
				n++;
			}
			aviso(n == 0 ? tr("There are no ilines.") : Utils::make_string(user->mLang, "End of list. %d ilines.", n));
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_CL);
}
