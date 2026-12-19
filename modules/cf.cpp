/* 
 * ChanFix para ZeusiRCd. Basado en el ChanFix de Atheme (modules/chanfix), sin puntuaciones.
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
#include "chanfix.h"

#include <fnmatch.h>

using namespace std;

class CMD_CF : public Module
{
	public:
	CMD_CF() : Module("CF", 50, false) {};
	~CMD_CF() {};

	static void say(User *user, const std::string &svc, const std::string &text) {
		user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + text);
	}

	static std::string when(time_t t) {
		char buf[64];
		struct tm tm;
		localtime_r(&t, &tm);
		strftime(buf, sizeof(buf), "%d-%m-%Y %H:%M", &tm);
		return buf;
	}

	virtual void command(User *user, std::string message) override {
		message = message.substr(message.find_first_of(" \t") + 1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
		if (cmd != "HELP")
			DebugServ::say("CHANFIXSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " " + ChanFix::Svc() + " " + cmd);
		const std::string svc = ChanFix::Svc();
		if (UnknownCommand(user, svc, cmd, {"FIX","HELP","INFO","LIST","MARK","NOFIX"})) return;
		auto tr = [&](const char *k) { return Utils::make_string(user->mLang, k); };

		if (cmd == "HELP") {
			if (split.size() > 1) {
				std::string t = split[1];
				std::transform(t.begin(), t.end(), t.begin(), ::toupper);
				if (HelpRankDenied(user, svc, (t == "INFO" || t == "LIST") ? 1 : 2))
					return;
				if (t == "FIX")
					SendHelpTopic(user, svc, "FIX", "Da @ al usuario que lleva más tiempo en un canal sin operadores (OPER o superior).", "FIX <#canal>");
				else if (t == "INFO")
					SendHelpTopic(user, svc, "INFO", "Muestra el estado de ChanFix en un canal.", "INFO <#canal>");
				else if (t == "LIST")
					SendHelpTopic(user, svc, "LIST", "Lista los canales con NOFIX o MARK.", "LIST [patrón]");
				else if (t == "MARK")
					SendHelpTopic(user, svc, "MARK", "Deja o quita una nota informativa sobre un canal (OPER o superior).", "MARK <#canal> <ON|OFF> [nota]");
				else if (t == "NOFIX")
					SendHelpTopic(user, svc, "NOFIX", "Excluye un canal de ChanFix, o lo vuelve a incluir (OPER o superior).", "NOFIX <#canal> <ON|OFF> [motivo]");
				else
					say(user, svc, tr("There is no help for that command."));
				return;
			}
			SendHelpBlock(user, svc, "cf",
				{"ChanFix devuelve el @ a los canales sin registrar que se quedan sin operadores."},
				{{"Comandos para IRCops:", {{"FIX", "Da @ al usuario más antiguo de un canal sin operadores."}, {"INFO", "Estado de ChanFix en un canal."}, {"LIST", "Canales con NOFIX o MARK."}, {"MARK", "Nota informativa sobre un canal."}, {"NOFIX", "Excluye un canal de ChanFix."}}}},
				{"ChanFix actúa solo, sin puntuaciones: cuando un canal sin registrar lleva un tiempo sin @ ni %, da @ a quien lleva más tiempo dentro."});
			return;
		}

		const int rank = StaffRankOf(user);
		if (rank < ((cmd == "INFO" || cmd == "LIST") ? 1 : 2)) {
			say(user, svc, tr("You need to be an IRCop to use this command."));
			return;
		}

		if (cmd == "LIST") {
			std::string pat = split.size() > 1 ? split[1] : "*";
			auto rows = DB::SQLiteReturnVectorVector("SELECT CANAL, NOFIX_T, MARK_T FROM CHANFIX ORDER BY CANAL;");
			int n = 0;
			for (auto &r : rows) {
				if (r.size() < 3 || fnmatch(pat.c_str(), r[0].c_str(), FNM_CASEFOLD) != 0)
					continue;
				std::string flags;
				if (atoll(r[2].c_str()) != 0) flags += " [marked]";
				if (atoll(r[1].c_str()) != 0) flags += " [nofix]";
				say(user, svc, r[0] + flags);
				n++;
			}
			if (n == 0)
				say(user, svc, tr("There are no channels with NOFIX or MARK."));
			else
				say(user, svc, Utils::make_string(user->mLang, "End of list. %d channels.", n));
			return;
		}

		if (split.size() < 2) {
			if (cmd == "FIX") say(user, svc, tr("Syntax: FIX <#channel>"));
			else if (cmd == "INFO") say(user, svc, tr("Syntax: INFO <#channel>"));
			else if (cmd == "MARK") say(user, svc, tr("Syntax: MARK <#channel> <ON|OFF> [note]"));
			else say(user, svc, tr("Syntax: NOFIX <#channel> <ON|OFF> [reason]"));
			return;
		}
		const std::string chname = split[1];
		if (Utils::checkchan(chname) == false || DB::EscapeChar(chname) == true) {
			say(user, svc, tr("The channel name is not valid."));
			return;
		}
		Channel *chan = Channel::FindChannel(chname) ? Channel::GetChannel(chname) : nullptr;

		if (cmd == "INFO") {
			ChanFix::Info i = ChanFix::Get(chname);
			int delay = 0;
			bool on = ChanFix::Enabled(delay);
			say(user, svc, Utils::make_string(user->mLang, "Information on %s:", chname.c_str()));
			if (chan == nullptr)
				say(user, svc, tr("The channel does not exist right now."));
			else {
				say(user, svc, Utils::make_string(user->mLang, "Users: %d, operators: %d, halfops: %d.", (int) chan->users.size(), (int) chan->operators.size(), (int) chan->halfoperators.size()));
				if (chan->mode_r == true)
					say(user, svc, tr("The channel is registered: ChanFix does not handle it."));
				else if (chan->operators.empty() && chan->halfoperators.empty()) {
					time_t s = ChanFix::OplessSince(chan->name);
					if (s != 0)
						say(user, svc, Utils::make_string(user->mLang, "Without operators since: %s.", when(s).c_str()));
					else
						say(user, svc, tr("The channel has no operators."));
				}
			}
			if (i.nofix)
				say(user, svc, Utils::make_string(user->mLang, "NOFIX: set by %s on %s. Reason: %s", i.nofixBy.c_str(), when(i.nofixTime).c_str(), i.nofixReason.c_str()));
			if (i.mark)
				say(user, svc, Utils::make_string(user->mLang, "MARK: set by %s on %s. Note: %s", i.markBy.c_str(), when(i.markTime).c_str(), i.markNote.c_str()));
			if (on)
				say(user, svc, Utils::make_string(user->mLang, "Automatic fix: enabled (wait: %d seconds).", delay));
			else
				say(user, svc, tr("Automatic fix: disabled."));
			return;
		}

		if (Server::HUBExiste() == false) {
			say(user, svc, tr("The HUB doesnt exists, DBs are in read-only mode."));
			return;
		}

		if (cmd == "FIX") {
			if (chan == nullptr)
				say(user, svc, Utils::make_string(user->mLang, "The channel %s does not exist.", chname.c_str()));
			else if (chan->mode_r == true)
				say(user, svc, Utils::make_string(user->mLang, "The channel %s is registered: ChanFix does not handle it.", chan->name.c_str()));
			else if (ChanFix::IsNoFix(chan->name) == true)
				say(user, svc, Utils::make_string(user->mLang, "The channel %s has NOFIX set.", chan->name.c_str()));
			else if (chan->operators.empty() == false || chan->halfoperators.empty() == false)
				say(user, svc, Utils::make_string(user->mLang, "The channel %s still has operators.", chan->name.c_str()));
			else {
				std::string quien = ChanFix::Fix(chan, true);
				if (quien.empty())
					say(user, svc, Utils::make_string(user->mLang, "Nobody in %s can be given operator status.", chan->name.c_str()));
				else
					say(user, svc, Utils::make_string(user->mLang, "%s has been given operator status in %s.", quien.c_str(), chan->name.c_str()));
			}
			return;
		}

		// MARK y NOFIX: ON con texto, OFF sin texto
		if (split.size() < 3) {
			say(user, svc, cmd == "MARK" ? tr("Syntax: MARK <#channel> <ON|OFF> [note]") : tr("Syntax: NOFIX <#channel> <ON|OFF> [reason]"));
			return;
		}
		std::string onoff = split[2];
		std::transform(onoff.begin(), onoff.end(), onoff.begin(), ::toupper);
		std::string texto;
		for (unsigned int i = 3; i < split.size(); i++)
			texto += (i > 3 ? " " : "") + split[i];
		if (onoff != "ON" && onoff != "OFF") {
			say(user, svc, cmd == "MARK" ? tr("Syntax: MARK <#channel> <ON|OFF> [note]") : tr("Syntax: NOFIX <#channel> <ON|OFF> [reason]"));
			return;
		}
		const bool on = onoff == "ON";
		if (on && texto.empty()) {
			say(user, svc, cmd == "MARK" ? tr("A note is needed.") : tr("A reason is needed."));
			return;
		}
		if (DB::EscapeChar(texto) == true) {
			say(user, svc, tr("The text contains non-valid characters."));
			return;
		}
		if (texto.length() > 200)
			texto.resize(200);
		bool ok = (cmd == "MARK") ? ChanFix::SetMark(chname, on, user->mNickName, texto) : ChanFix::SetNoFix(chname, on, user->mNickName, texto);
		if (ok == false) {
			say(user, svc, tr("The record can not be inserted."));
			return;
		}
		DebugServ::say("CHANFIXSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + (on ? "pone " : "quita ") + cmd + " en" + DebugServ::BLUE + " " + chname);
		if (cmd == "MARK")
			say(user, svc, Utils::make_string(user->mLang, on ? "MARK set on %s." : "MARK removed from %s.", chname.c_str()));
		else
			say(user, svc, Utils::make_string(user->mLang, on ? "NOFIX set on %s." : "NOFIX removed from %s.", chname.c_str()));
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_CF);
}
