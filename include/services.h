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
#pragma once

#include <string>
#include <set>

#include "ZeusiRCd.h"

class NickServ
{
  public:
	static void Message(User *user, std::string mensaje);
	static bool IsRegistered(std::string nickname);
	static bool Login (const std::string &nickname, const std::string &pass); static bool IsSuspended (const std::string &nickname);
	static int GetNicks();
	static bool GetOption(const std::string &option, std::string nickname);
	static void UpdateLogin (User *user);
	static std::string GetvHost (std::string nickname);
	static int MemoNumber(const std::string& nick);
	static void checkmemos(User *user);
	static std::string GetLang (std::string nickname);
	// Datos extra del nick (tabla NICKINFO). Los textos van en base64; PRIVATE y QUIT valen "1". valor vacio = borrar.
	static std::string GetInfo (const std::string &nick, const std::string &field);
	static bool SetInfo (const std::string &nick, const std::string &field, const std::string &value);
	// Borra todos los datos extra y marcas de un nick (al hacer DROP, caducar o prohibirlo)
	static void DropInfo (const std::string &nick);
	static bool IsForbidden (const std::string &nick);
	// Guarda el ultimo mensaje de salida de un nick identificado
	static void SaveQuit (const std::string &nick, const std::string &msg);
};

// SILENCE: lista de mascaras que no pueden escribirte en privado (en memoria, mientras estas conectado)
class Silence
{
  public:
	static const unsigned int MAX = 15;
	// "nick" -> nick!*@* ; "user@host" -> *!user@host ; nick!user@host se deja igual (todo en minusculas)
	static std::string Normalize (const std::string &mask);
	// prefijo = nick!ident@host del que escribe
	static bool Blocked (User *target, const std::string &prefix);
	static bool Add (User *user, const std::string &mask);
	static bool Remove (User *user, const std::string &mask);
	static std::vector<std::string> List (User *user);
	static void Clear (User *user);
};

// WATCH / ISON: lista de nicks vigilados (en memoria, mientras estas conectado) y avisos de entrada y salida.
// Online/Offline los llama el servidor cuando un nick aparece o desaparece (conexion, QUIT, cambio de nick, split).
class Watch
{
  public:
	static const unsigned int MAX = 128;
	// false si la lista esta llena
	static bool Add (User *user, const std::string &nick, bool away = false);
	static bool Remove (User *user, const std::string &nick);
	static void Clear (User *user);
	// nicks tal como se anadieron
	static std::vector<std::string> List (User *user);
	// cuantos usuarios vigilan este nick
	static unsigned int WatchedBy (const std::string &nick);
	// host que se ve en los avisos: vhost o cloak, nunca la IP real
	static std::string Host (User *user);
	// nick de un servicio (NiCK, ChanServ...): devuelve ident y host con los que se anuncia
	static bool Service (const std::string &nick, std::string &ident, std::string &host);
	// true si el usuario ya esta conectado del todo (anunciado con Online y sin Offline)
	static bool Present (User *user);
	// Avisa 597/598/599 a quien vigila este nick con la opcion A (away) de WATCH
	static void Away (User *user, bool on, bool antes);
	// Avisa 600 a quien vigila este nick (solo una vez por usuario hasta que haga Offline)
	static void Online (User *user);
	// Avisa 601 con el nick indicado; devuelve false si el usuario no estaba anunciado
	static bool Offline (User *user, const std::string &nick);
	// Quita la lista del usuario y su estado al desconectarse
	static void Drop (User *user);
};

// WHOWAS: guarda los datos de un nick cuando se desconecta o lo cambia
class Whowas
{
  public:
	static const int MAX_ENTRIES = 5;
	static const int DAYS = 7;
	static void Record (User *user);
	static void Prune ();
};

class MemoServ
{
  public:
	// Limites (zeus.yaml, seccion memo:)
	static int MaxPerNick();
	static int MaxLength();
	static int Interval();
	static int IgnoreLimit();
	static int Count (const std::string &dest);
	static int CountNew (const std::string &dest);
	// Cuando avisa de memos nuevos a un nick: ON (por defecto), LOGON, NEW u OFF
	static std::string Notify (const std::string &nick);
	// Envia un memo a un nick o a un canal (#canal). Devuelve "" si sale bien o el texto del error.
	static std::string Send (User *from, const std::string &dest, const std::string &text);
	static void NotifyLogin (User *user);
	static void NotifyChannelJoin (User *user, const std::string &channel);
	static void DropChannel (const std::string &channel);
};

class ChanServ
{
  public:
	static void Message(User *user, std::string mensaje);
	static bool IsRegistered(std::string channel);
	static bool IsFounder(std::string nickname, std::string channel);
	static int Access (std::string nickname, std::string channel);
	// Acceso real de un usuario conectado: con SECURE solo cuenta si esta identificado (+r)
	static int UserAccess (User *user, const std::string &channel);
	// SECUREOPS / SECUREVOICES: true si dar +o o +v (mode) a target esta prohibido en este canal
	static bool SecureBlocks (Channel *chan, User *target, char mode);
	// Quita @ y + a quien no tenga acceso, si SECUREOPS / SECUREVOICES estan activos
	static void EnforceSecure (Channel *chan);
	// LEVELS: rango minimo (1 VOP .. 5 fundador) para una opcion; def si el canal no la ha cambiado
	static int Level (const std::string &channel, const std::string &option, int def);
	static bool IsSuspended (const std::string &channel);
	static bool IsForbidden (const std::string &channel);
	// Ejecuta SQL y lo replica al resto de servidores (si no es cluster)
	static bool ExecDB (std::string sql);
	// Dato de texto de un canal (tabla CHANINFO). Los campos de texto van en base64; SUCCESSOR en claro.
	static std::string GetInfo (const std::string &channel, const std::string &field);
	// AUTOLIMIT: pone +l segun los usuarios del canal
	static void AutoLimit (Channel *chan);
	static void AutoLimitTick ();
	// DEBUG: aviso al canal cuando se usan los comandos de CHaN
	static void DebugNotice (Channel *chan, const std::string &text);
	static void CheckModes(User *user, const std::string &channel);
	static bool IsAKICK(std::string mascara, const std::string &canal);
	static bool CheckKEY(const std::string &canal, std::string key);
	static bool IsKEY(const std::string &canal);
	static int GetChans();
	static int HasMode(const std::string &canal, std::string mode);
	static bool CanRegister(User *user, std::string channel);
	static void DoRegister(User *user, Channel *chan);
	static bool CanGeoIP(User *user, std::string channel);
};

class HostServ
{
  public:
	static void Message(User *user, std::string message);
	static bool CheckPath(std::string path);
	static bool Owns(User *user, std::string path);
	static bool DeletePath(std::string &path);
	static bool PathIsInvalid (std::string path);
	static bool GotRequest (std::string user);
	static int HowManyPaths(const std::string &nickname);
	static bool IsReqRegistered(std::string path);
};

class OperServ
{
  public:
	static void Message(User *user, std::string message);
	static bool IsGlined(std::string ip); static bool IsShunned(std::string ip);
	static std::string ReasonGlined(const std::string &ip);
	static bool IsTGlined(std::string ip);
	static void ExpireTGline ();
	static std::string ReasonTGlined(const std::string &ip);
	static bool IsSpammed(std::string mask);
	static bool IsOper(std::string nick);
	static bool IsSpam(std::string mask, std::string flags);
	static void ApplyGlines ();
	static int IsException(std::string ip, std::string option);
	static bool CanGeoIP(std::string ip);
};

class Memo
{
  public:
	std::string sender;
	std::string receptor;
	time_t time;
	std::string mensaje;
};

typedef std::set<Memo*> Memos;
