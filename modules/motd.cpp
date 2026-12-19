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

// MOTD: mensaje del dia. Se muestra al conectar y con /MOTD.
// Lee el archivo "motd.txt" (o el de la clave motd_file de zeus.yaml) cada vez que se pide,
// asi que basta con editarlo, sin reiniciar. Formato estandar: 375, 372 (una por linea) y 376.

#include "ZeusiRCd.h"
#include "module.h"
#include "Config.h"
#include "Utils.h"
#include <fstream>
#include <vector>

class CMD_Motd : public Module
{
	public:
	CMD_Motd() : Module("MOTD", 50, false) {};
	~CMD_Motd() {};
	virtual void command(User *user, std::string message) override {
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		std::string ruta = "motd.txt";
		if (config["motd_file"])
			ruta = config["motd_file"].as<std::string>();
		std::ifstream f(ruta);
		if (!f) {
			user->SendAsServer("422 " + user->mNickName + " :MOTD File is missing");
			return;
		}
		std::vector<std::string> lineas;
		std::string l;
		while (lineas.size() < 100 && std::getline(f, l)) {
			// Se descartan los caracteres de control salvo los de formato IRC (negrita, color, normal, reverso, cursiva, subrayado).
			std::string limpio;
			for (unsigned char c : l) {
				if (c == '\t') limpio.push_back(' ');
				else if (c >= 32 || c == 2 || c == 3 || c == 15 || c == 22 || c == 29 || c == 31) limpio.push_back((char) c);
			}
			// Una linea IRC completa admite 512 bytes: se corta a 400 sin partir un caracter UTF-8.
			if (limpio.size() > 400) {
				size_t corte = 400;
				while (corte > 0 && (((unsigned char) limpio[corte]) & 0xC0) == 0x80)
					corte--;
				limpio.resize(corte);
			}
			lineas.push_back(limpio);
		}
		if (lineas.empty()) {
			user->SendAsServer("422 " + user->mNickName + " :MOTD File is missing");
			return;
		}
		user->SendAsServer("375 " + user->mNickName + " :- " + config["serverName"].as<std::string>() + " Message of the day -");
		for (const auto &x : lineas)
			user->SendAsServer("372 " + user->mNickName + " :- " + x);
		user->SendAsServer("376 " + user->mNickName + " :End of /MOTD command.");
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Motd);
}
