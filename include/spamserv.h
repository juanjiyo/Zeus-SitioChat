/*
 * SpamServ para ZeusiRCd: proteccion antispam por canal.
 *
 * Portado a ZeusiRCd a partir de SpamServ de x3 (https://github.com/evilnet/x3, src/spamserv.c y
 * src/spamserv.h, Copyright 2004 feigling; GNU General Public License v3 o posterior). Zeus es GPL v3.
 * Se conserva el diseno (detecciones por canal, nivel de aviso por usuario que baja con el tiempo, castigos
 * escalonados, excepciones por nivel de acceso y cuentas de confianza) y se corrigen los fallos del original:
 * los avisos previos (publicidad, palabras prohibidas, mayusculas) nunca caducaban por un signo invertido,
 * check_caps perdia memoria, una excepcion por tipo abortaba el resto de comprobaciones y las banderas de
 * castigo se quedaban puestas para siempre.
 *
 * Esto es parte de ZeusiRCd: se puede redistribuir y modificar bajo los terminos de la GPL v3.
 */
#pragma once

#include <string>
#include <vector>
#include <ctime>
#include "ZeusiRCd.h"

namespace SpamServ {

// Banderas de canal (columna FLAGS de la tabla SPAMSERV)
enum : unsigned {
	CHAN_SPAMSCAN      = 0x01,
	CHAN_CHANFLOODSCAN = 0x02,
	CHAN_JOINFLOOD     = 0x04,
	CHAN_ADV_SCAN      = 0x08,
	CHAN_BADWORDSCAN   = 0x20,
	CHAN_CAPSSCAN      = 0x40
};
static const unsigned CHAN_FLAGS_DEFAULT = CHAN_SPAMSCAN | CHAN_CHANFLOODSCAN | CHAN_JOINFLOOD;

// Constantes de x3 (spamserv.h)
static const int SPAM_WARNLEVEL = 1;
static const int FLOOD_WARNLEVEL = 1;
static const int ADV_WARNLEVEL = 2;
static const int BAD_WARNLEVEL = 2;
static const int CAPS_WARNLEVEL = 2;
static const int MAX_WARNLEVEL = 6;
static const int KILL_WARNLEVEL = 3;
static const int FLOOD_EXPIRE = 5;            // segundos de la ventana de flood
static const int FLOOD_MAX_LINES = 8;
static const int JOINFLOOD_EXPIRE = 450;      // segundos de la ventana de entradas
static const int JOINFLOOD_MAX = 3;
static const int JOINFLOOD_B_DURATION = 900;  // ban por join flood
static const int ADV_EXPIRE = 900;            // el aviso previo caduca a los 15 min
static const int BAD_EXPIRE = 900;
static const int CAPS_EXPIRE = 900;
static const int WARNLEVEL_STEP = 1800;       // el nivel de aviso baja 1 punto cada 30 min
static const int KILL_EXPIRE = 1800;          // se recuerda a un usuario echado por kill 30 min

// Reacciones por tipo, como numero (la ayuda y SET usan 0-4) y como letra (interna)
//  0 k expulsar | 1 b expulsar y banear | 2 s ban corto | 3 l ban largo | 4 d kill (solo IRCops)
inline char ReactionLetter(int n) { return n >= 0 && n <= 4 ? "kbsld"[n] : 's'; }
inline int ReactionNumber(char c) { for (int i = 0; i < 5; i++) if ("kbsld"[i] == c) return i; return 2; }
// SPAMLIMIT: 0-4 -> 2-6 mensajes iguales
inline int SpamLimitValue(int n) { return n >= 0 && n <= 4 ? n + 2 : 3; }

struct ChanCfg {
	std::string name;
	unsigned flags = CHAN_FLAGS_DEFAULT;
	// [0] limite de spam (a-e) [1] publicidad [2] aviso (spam y flood) [3] palabras [4] mayusculas
	std::string info = "blsss";
	int exceptlevel = 4;            // desde este nivel de acceso de CHaN (1 VOP .. 5 fundador) no se comprueba nada
	int exceptspamlevel = 2;
	int exceptadvlevel = 2;
	int exceptbadwordlevel = 2;
	int exceptcapslevel = 2;
	int exceptfloodlevel = 2;
	int capsmin = 10;
	int capspercent = 25;
	time_t suspend_expiry = 0;      // 0 = no suspendido; -1 = suspendido sin caducidad
	std::string registered_by;
	time_t registered = 0;
	std::vector<std::string> exceptions;
	std::vector<std::string> badwords;
	time_t loaded = 0;              // cuando se leyo de la base de datos (cache)
	bool suspended() const { return suspend_expiry != 0; }
};

// Nick del servicio ("SpamServ!services@host") y si esta activado (clave spamserv: en zeus.yaml)
std::string Svc();
std::string SvcNick();
bool Enabled();

// ---- Lo llaman privmsg.cpp, notice.cpp, join.cpp y part.cpp, solo para usuarios de ESTE servidor ----
// Un mensaje (PRIVMSG o NOTICE) de un usuario a un canal. Devuelve false si el mensaje no debe entregarse (nunca hoy).
void OnChannelMessage(User *user, Channel *chan, const std::string &text);
void OnJoin(User *user, Channel *chan);
void OnPart(User *user, Channel *chan);
// Cada 30 s en todos los servidores: borra estados de usuarios que ya no estan y avisa caducidades
void Tick();

// ---- Configuracion de canal (cache de unos segundos; se invalida en este servidor al cambiar) ----
bool GetChan(const std::string &channel, ChanCfg &out);
bool IsRegistered(const std::string &channel);
bool Register(const std::string &channel, const std::string &by);
bool Unregister(const std::string &channel);
bool Save(const ChanCfg &cfg);
bool SetSuspend(const std::string &channel, time_t expiry);
std::vector<std::string> RegisteredChannels();

// ---- Palabras ----
bool SafeText(const std::string &text);
// kind: "bad" o "exc"
bool AddWord(const std::string &channel, const std::string &kind, const std::string &word);
bool DelWord(const std::string &channel, const std::string &kind, const std::string &word);

// ---- Cuentas de confianza (channel = "#canal" o "global") ----
struct Trust { std::string account, channel, issuer; time_t issued = 0; };
bool AddTrust(const std::string &account, const std::string &channel, const std::string &issuer);
bool DelTrust(const std::string &account, const std::string &channel);
std::vector<Trust> ListTrust(const std::string &channel);
bool IsTrusted(const std::string &account, const std::string &channel);

// Palabras prohibidas y excepciones globales (zeus.yaml, spamserv: global_badwords / global_exceptions)
std::vector<std::string> GlobalWords(const std::string &kind);

// ---- Estadisticas para STATUS ----
struct Stats { size_t users = 0, killed = 0, channels = 0; };
Stats GetStats();

// Texto del motivo de un castigo (aviso de reglas de la red si estan configuradas)
std::string Warning(const std::string &lang, const char *what);

// Duraciones (zeus.yaml, spamserv:) en segundos
int ShortBanDuration();
int LongBanDuration();
int GlineDuration();
}
