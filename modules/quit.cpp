/* 
 * This file is part of the ZeusiRCd distribution (https://github.com/Pryancito/zeusircd).
 * Copyright (c) 2019 Rodrigo Santidrian AKA Pryan.
 * 
 * This program is free software: you can redistribute it and/or modify  
 * it under the terms of the GNU General Public License as published by  
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but 
 * WITHOUT ANY WARRANTY; without even the implied warranty of 
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU 
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License 
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "ZeusiRCd.h"
#include "module.h"

class CMD_Quit : public Module
{
	public:
	CMD_Quit() : Module("QUIT", 50, false) {};
	~CMD_Quit() {};
	virtual void command(User *user, std::string message) override {
		// Motivo del QUIT (QUIT :motivo): se guarda para NiCK INFO
		const size_t sp = message.find_first_of(" \t");
		if (sp != std::string::npos) {
			std::string motivo = message.substr(sp + 1);
			if (motivo.empty() == false && motivo[0] == ':')
				motivo.erase(0, 1);
			user->QuitMsg = motivo.substr(0, 100);
		}
		user->Exit(true);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Quit);
}
