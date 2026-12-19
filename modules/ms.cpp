/*
 * MeMo (MemoServ): memos a nicks y canales registrados, guardados en la base de datos.
 * Comandos: SEND, LIST, READ, DEL, SET NOTIFY y NOMEMOS.
 * Limites (zeus.yaml, seccion memo:): max_per_nick, max_length, interval, ignore_limit.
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
#include "base64.h"

#include <algorithm>
#include <ctime>

class CMD_MS : public Module
{
	public:
	CMD_MS() : Module("MS", 50, false) {};
	~CMD_MS() {};

	virtual void command(User *user, std::string message) override {
		message = message.substr(message.find_first_of(" \t") + 1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (split.size() == 0)
			return;

		const std::string svc = config["memoserv"].as<std::string>();
		auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
		auto fecha = [](long long t) { char b[32]; time_t tt = (time_t) t; struct tm tm; localtime_r(&tt, &tm); strftime(b, sizeof(b), "%d/%m/%Y %H:%M:%S", &tm); return std::string(b); };
		auto mayus = [](std::string s) { std::transform(s.begin(), s.end(), s.begin(), ::toupper); return s; };

		std::string cmd = mayus(split[0]);
		if (cmd != "HELP")
			DebugServ::say("MEMOSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " MeMo " + DebugServ::RED + cmd);
		if (UnknownCommand(user, svc, cmd, {"DEL", "HELP", "LIST", "NOMEMOS", "READ", "SEND", "SET"}))
			return;

		if (cmd == "HELP") {
			if (split.size() == 1) {
				SendHelpBlock(user, svc, "ms",
					{"MeMo te permite enviar mensajes a nicks y canales registrados, estén conectados o no."},
					{{"Comandos:", {{"SEND", "Envía un memo a un nick o a un canal."}, {"LIST", "Lista tus memos o los de un canal."}, {"READ", "Lee un memo."}, {"DEL", "Borra uno o todos los memos."}, {"SET", "Elige cuándo te avisan de memos nuevos."}, {"NOMEMOS", "Bloquea a nicks para que no puedan enviarte memos."}}}},
					{});
				return;
			}
			const std::string c = mayus(split[1]);
			if (c == "SEND")
				SendHelpTopic(user, svc, "SEND", "Envía un memo a un nick registrado o a un canal registrado (#canal). Lo recibe al momento si está conectado, y si no, cuando se identifique. Los memos de un canal los leen quienes tengan el nivel MEMO en ese canal (SOP por defecto). Necesitas estar identificado y esperar unos segundos entre envíos.", "send <nick|#canal> <texto>");
			else if (c == "LIST")
				SendHelpTopic(user, svc, "LIST", "Lista tus memos, o los de un canal si tienes acceso. Con NEW solo salen los no leídos.", "list [#canal] [new]");
			else if (c == "READ")
				SendHelpTopic(user, svc, "READ", "Muestra el contenido de un memo por su número, o todos los no leídos con NEW.", "read [#canal] <número|new>");
			else if (c == "DEL")
				SendHelpTopic(user, svc, "DEL", "Borra un memo por su número, o todos con ALL. Al borrar uno, los siguientes cambian de número.", "del [#canal] <número|all>");
			else if (c == "SET")
				SendHelpTopic(user, svc, "SET", "SET NOTIFY elige cuándo te avisan de memos nuevos. ON: al conectarte, al quitar el /AWAY y cuando te llega uno. LOGON: solo al conectarte y al quitar el /AWAY. NEW: solo cuando te llega uno. OFF: nunca.", "set notify <on|logon|new|off>");
			else if (c == "NOMEMOS")
				SendHelpTopic(user, svc, "NOMEMOS", "Gestiona la lista de nicks que no pueden enviarte memos. ADD añade a uno, DEL lo quita y LIST muestra la lista.", "nomemos <add|del|list> [nick]");
			else
				aviso(Utils::make_string(user->mLang, "There is no help for that command."));
			return;
		}

		// Todo lo demas necesita un nick identificado
		if (user->getMode('r') == false) {
			aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
			return;
		}

		// Memos de un canal: hace falta el nivel MEMO de ese canal
		auto permiso = [&](const std::string &ch) {
			if (Utils::checkchan(ch) == false || DB::EscapeChar(ch) == true || ChanServ::IsRegistered(ch) == false) {
				aviso(Utils::make_string(user->mLang, "The channel %s is not registered.", ch.c_str()));
				return false;
			}
			if (ChanServ::UserAccess(user, ch) < ChanServ::Level(ch, "MEMO", 4)) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return false;
			}
			return true;
		};
		auto cargar = [&](const std::string &dest) {
			return DB::SQLiteReturnVectorVector("SELECT SENDER, TIEMPO, LEIDO, TEXTO FROM MEMOS WHERE DEST='" + dest + "' ORDER BY TIEMPO, SENDER, TEXTO;");
		};

		if (cmd == "SEND") {
			if (split.size() < 3) {
				aviso(Utils::make_string(user->mLang, "Syntax: SEND <nick|#channel> <text>"));
				return;
			}
			std::string texto;
			for (size_t k = 2; k < split.size(); k++) texto += (k > 2 ? " " : "") + split[k];
			if (texto.length() > 0 && texto[0] == ':') texto.erase(0, 1);
			const std::string err = MemoServ::Send(user, split[1], texto);
			aviso(err.empty() ? Utils::make_string(user->mLang, "Memo sent to %s.", split[1].c_str()) : err);
			return;
		} else if (cmd == "LIST" || cmd == "READ" || cmd == "DEL") {
			// [#canal] opcional delante
			std::string dest = user->mNickName;
			size_t idx = 1;
			if (split.size() > 1 && split[1][0] == '#') {
				dest = split[1];
				idx = 2;
				if (permiso(dest) == false)
					return;
			}
			const std::string arg = split.size() > idx ? mayus(split[idx]) : "";
			if (dest[0] == '#' && DB::EscapeChar(dest) == true)
				return;
			auto memos = cargar(dest);
			if (cmd == "LIST") {
				const bool nuevo = (arg == "NEW");
				int mostrados = 0;
				aviso(Utils::make_string(user->mLang, "Memos of %s:", dest.c_str()));
				for (size_t i = 0; i < memos.size(); i++) {
					auto &m = memos[i];
					if (m.size() < 4) continue;
					const bool leido = atoi(m[2].c_str()) != 0;
					if (nuevo && leido) continue;
					std::string txt = decode_base64(m[3]);
					if (txt.length() > 40) txt = txt.substr(0, 40) + "...";
					aviso("    " + std::to_string(i + 1) + "  [" + fecha(atoll(m[1].c_str())) + "]  " + m[0] + (leido ? "" : "  (" + Utils::make_string(user->mLang, "Unread") + ")") + "  " + txt);
					mostrados++;
				}
				if (mostrados == 0)
					aviso(Utils::make_string(user->mLang, nuevo ? "%s has no new memos." : "%s has no memos.", dest.c_str()));
				aviso(Utils::make_string(user->mLang, "End of the list (%d).", mostrados));
				return;
			}
			if (cmd == "READ") {
				if (arg.empty()) {
					aviso(Utils::make_string(user->mLang, "Syntax: READ [#channel] <number|NEW>"));
					return;
				}
				auto leer = [&](size_t i) {
					auto &m = memos[i];
					if (m.size() < 4) return;
					aviso(Utils::make_string(user->mLang, "Memo %d from %s (%s):", (int) (i + 1), m[0].c_str(), fecha(atoll(m[1].c_str())).c_str()));
					aviso("    " + decode_base64(m[3]));
					if (atoi(m[2].c_str()) == 0 && Server::HUBExiste() == true)
						ChanServ::ExecDB("UPDATE MEMOS SET LEIDO=1 WHERE DEST='" + dest + "' AND SENDER='" + m[0] + "' AND TIEMPO=" + std::to_string(atoll(m[1].c_str())) + " AND TEXTO='" + m[3] + "';");
				};
				if (arg == "NEW") {
					int n = 0;
					for (size_t i = 0; i < memos.size(); i++)
						if (memos[i].size() >= 4 && atoi(memos[i][2].c_str()) == 0) { leer(i); n++; }
					if (n == 0)
						aviso(Utils::make_string(user->mLang, "%s has no new memos.", dest.c_str()));
					return;
				}
				const int n = atoi(arg.c_str());
				if (n < 1 || (size_t) n > memos.size()) {
					aviso(Utils::make_string(user->mLang, "The memo %d does not exist.", n));
					return;
				}
				leer(n - 1);
				return;
			}
			// DEL
			if (arg.empty()) {
				aviso(Utils::make_string(user->mLang, "Syntax: DEL [#channel] <number|ALL>"));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			if (arg == "ALL") {
				ChanServ::ExecDB("DELETE FROM MEMOS WHERE DEST='" + dest + "';");
				aviso(Utils::make_string(user->mLang, "All the memos of %s have been deleted.", dest.c_str()));
				return;
			}
			const int n = atoi(arg.c_str());
			if (n < 1 || (size_t) n > memos.size() || memos[n - 1].size() < 4) {
				aviso(Utils::make_string(user->mLang, "The memo %d does not exist.", n));
				return;
			}
			auto &m = memos[n - 1];
			ChanServ::ExecDB("DELETE FROM MEMOS WHERE DEST='" + dest + "' AND SENDER='" + m[0] + "' AND TIEMPO=" + std::to_string(atoll(m[1].c_str())) + " AND TEXTO='" + m[3] + "';");
			aviso(Utils::make_string(user->mLang, "The memo %d has been deleted.", n));
			return;
		} else if (cmd == "SET") {
			if (split.size() < 3 || mayus(split[1]) != "NOTIFY") {
				aviso(Utils::make_string(user->mLang, "Syntax: SET NOTIFY <ON|LOGON|NEW|OFF>"));
				return;
			}
			const std::string v = mayus(split[2]);
			if (v != "ON" && v != "LOGON" && v != "NEW" && v != "OFF") {
				aviso(Utils::make_string(user->mLang, "Syntax: SET NOTIFY <ON|LOGON|NEW|OFF>"));
				return;
			} else if (NickServ::IsRegistered(user->mNickName) == false || Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			if (NickServ::SetInfo(user->mNickName, "MEMONOTIFY", v == "ON" ? "" : v) == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			aviso(Utils::make_string(user->mLang, "Memo notifications set to %s.", v.c_str()));
			return;
		} else if (cmd == "NOMEMOS") {
			const std::string sub = split.size() > 1 ? mayus(split[1]) : "";
			if (sub == "LIST") {
				auto filas = DB::SQLiteReturnVectorVector("SELECT IGNORADO FROM MEMOIGNORE WHERE NICK='" + user->mNickName + "' ORDER BY IGNORADO;");
				aviso(Utils::make_string(user->mLang, "Nicks that cannot send you memos:"));
				for (auto &f : filas)
					if (f.empty() == false) aviso("    " + f[0]);
				aviso(Utils::make_string(user->mLang, "End of the list (%d).", (int) filas.size()));
				return;
			}
			if ((sub != "ADD" && sub != "DEL") || split.size() < 3) {
				aviso(Utils::make_string(user->mLang, "Syntax: NOMEMOS <ADD|DEL|LIST> [nick]"));
				return;
			}
			const std::string nick = split[2];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			const bool existe = DB::SQLiteReturnString("SELECT IGNORADO FROM MEMOIGNORE WHERE NICK='" + user->mNickName + "' AND IGNORADO='" + nick + "';").empty() == false;
			if (sub == "ADD") {
				if (existe) {
					aviso(Utils::make_string(user->mLang, "The nick %s is already in your list.", nick.c_str()));
					return;
				} else if (DB::SQLiteReturnInt("SELECT COUNT(*) FROM MEMOIGNORE WHERE NICK='" + user->mNickName + "';") >= MemoServ::IgnoreLimit()) {
					aviso(Utils::make_string(user->mLang, "Your list is full."));
					return;
				}
				ChanServ::ExecDB("INSERT INTO MEMOIGNORE (NICK, IGNORADO) VALUES ('" + user->mNickName + "', '" + nick + "');");
				aviso(Utils::make_string(user->mLang, "The nick %s can no longer send you memos.", nick.c_str()));
			} else {
				if (existe == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not in your list.", nick.c_str()));
					return;
				}
				ChanServ::ExecDB("DELETE FROM MEMOIGNORE WHERE NICK='" + user->mNickName + "' AND IGNORADO='" + nick + "';");
				aviso(Utils::make_string(user->mLang, "The nick %s can send you memos again.", nick.c_str()));
			}
			return;
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_MS);
}
