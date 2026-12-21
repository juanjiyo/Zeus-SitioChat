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
#include "db.h"
#include "oper.h"
#include "Utils.h"
#include "Config.h"
#include "sha256.h"
#include "Server.h"

#include <vector>
#include <string>
#include <chrono>
#include <memory>
#include <unordered_map>
#include <cstring>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <thread>
#include <mutex>
#include <iterator>
#include <algorithm>

std::mutex mutex_db;

mysql::connect_options DB::initSQL() {
	mysql::connect_options options;
	options.server = config["database"]["host"].as<std::string>();
	options.username = config["database"]["user"].as<std::string>();
	options.password = config["database"]["pass"].as<std::string>();
	options.dbname = config["database"]["db"].as<std::string>();
	options.timeout = 30;
	options.read_timeout = 20;	// si el tunel/servidor deja de contestar, la consulta falla en vez de colgar el servidor
	options.write_timeout = 20;
	options.autoreconnect = true;
	options.init_command = "";
	options.charset = "";
	options.port = config["database"]["port"].as<unsigned int>();;
	return options;
}

bool DB::EscapeChar(std::string cadena) {
	return (cadena.find_first_of("\"'\r\n\t") != std::string::npos);
}

void DB::AlmacenaDB(std::string cadena) {
	mutex_db.lock();
	std::string id = cadena.substr(3, 32);
	std::string sql = "SELECT MAX(rowid) FROM LAST;";
	int rowid = DB::SQLiteReturnInt(sql);
	sql = "INSERT INTO LAST VALUES (" + std::to_string(rowid+1) + ", '" + id + "', \"" + cadena + "\", " + std::to_string(time(0)) + ");";
	DB::SQLiteNoReturn(sql);
	mutex_db.unlock();
	return;
}

int DB::Sync(Server *server, const std::string &id) {
	std::vector <std::string> datos;
	std::string sql = "SELECT rowid FROM LAST WHERE ID = '" + id + "' LIMIT 1;";
	std::string rowid = DB::SQLiteReturnString(sql);
	if (id == "0")
		rowid = "0";
	sql = "SELECT TEXTO FROM LAST WHERE rowid > " + rowid + " ORDER BY rowid ASC;";
	datos = DB::SQLiteReturnVector(sql);
	for (unsigned int i = 0; i < datos.size(); i++) {
		server->send(datos[i]);   // solo encola: el envio real lo hace el hilo trabajador de Server::send
	}
	return datos.size();
}

std::string DB::GetLastRecord () {
	std::string sql = "SELECT ID FROM LAST ORDER BY rowid DESC LIMIT 1;";
	std::string version = DB::SQLiteReturnString(sql);
	if (version == "")
		return "0";
	else
		return version;
}

std::string DB::GenerateID() {
	return sha256(std::to_string(rand()%999999999999*rand()%999999*time(0))).substr(0, 32);
}

void DB::IniciarDB () {
	std::string sql;
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS NICKS (NICKNAME VARCHAR(255) UNIQUE NOT NULL, PASS TEXT NOT NULL, EMAIL TEXT,URL TEXT, VHOST TEXT, REGISTERED INT , LASTUSED INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS NICKS (NICKNAME TEXT UNIQUE NOT NULL COLLATE NOCASE, PASS TEXT NOT NULL, EMAIL TEXT,URL TEXT, VHOST TEXT, REGISTERED INT , LASTUSED INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "NICKS") << std::endl;
	}
   	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS OPTIONS (NICKNAME VARCHAR(255) UNIQUE NOT NULL, NOACCESS INT DEFAULT 0, SHOWMAIL INT DEFAULT 0, NOMEMO INT DEFAULT 0, NOOP INT DEFAULT 0, ONLYREG INT DEFAULT 0, LANG TEXT, NOCOLOR INT DEFAULT 0 );";
   	else
		sql = "CREATE TABLE IF NOT EXISTS OPTIONS (NICKNAME TEXT UNIQUE NOT NULL COLLATE NOCASE, NOACCESS INT , SHOWMAIL INT, NOMEMO INT, NOOP INT, ONLYREG INT, LANG TEXT, NOCOLOR INT );";
     
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "OPTIONS") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CANALES (NOMBRE VARCHAR(255) UNIQUE NOT NULL, OWNER TEXT, MODOS TEXT, CLAVE TEXT, TOPIC TEXT, REGISTERED INT, LASTUSED INT, CMODOS TEXT );";
    else
		sql = "CREATE TABLE IF NOT EXISTS CANALES (NOMBRE TEXT UNIQUE NOT NULL COLLATE NOCASE, OWNER TEXT COLLATE NOCASE, MODOS TEXT, CLAVE TEXT, TOPIC TEXT, REGISTERED INT, LASTUSED INT, CMODOS TEXT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "CANALES") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS ACCESS (CANAL TEXT, ACCESO TEXT , USUARIO TEXT, ADDED TEXT );";
    else
		sql = "CREATE TABLE IF NOT EXISTS ACCESS (CANAL TEXT COLLATE NOCASE, ACCESO TEXT COLLATE NOCASE, USUARIO TEXT COLLATE NOCASE, ADDED TEXT COLLATE NOCASE );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "ACCESS") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS AKICK (CANAL TEXT, MASCARA TEXT , MOTIVO TEXT, ADDED TEXT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS AKICK (CANAL TEXT COLLATE NOCASE, MASCARA TEXT , MOTIVO TEXT, ADDED TEXT COLLATE NOCASE );";
     
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "AKICK") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS LAST (rowid INTEGER PRIMARY KEY, ID VARCHAR(255) UNIQUE NOT NULL, TEXTO  TEXT    NOT NULL, FECHA INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS LAST (rowid INTEGER PRIMARY KEY ASC, ID TEXT UNIQUE NOT NULL, TEXTO  TEXT    NOT NULL, FECHA INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "LAST") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS GLINE (IP VARCHAR(255) UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS GLINE (IP TEXT UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT COLLATE NOCASE );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "GLINE") << std::endl;
	}

	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS SHUN (IP VARCHAR(255) UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS SHUN (IP TEXT UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT COLLATE NOCASE );";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "SHUN") << std::endl;
	}

	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CHANFIX (CANAL VARCHAR(255) UNIQUE NOT NULL, NOFIX_BY TEXT, NOFIX_MOTIVO TEXT, NOFIX_T BIGINT, MARK_BY TEXT, MARK_NOTA TEXT, MARK_T BIGINT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS CHANFIX (CANAL TEXT UNIQUE NOT NULL COLLATE NOCASE, NOFIX_BY TEXT, NOFIX_MOTIVO TEXT, NOFIX_T INT, MARK_BY TEXT, MARK_NOTA TEXT, MARK_T INT );";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "CHANFIX") << std::endl;
	}

	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS NOEXPIRE (NOMBRE VARCHAR(255) UNIQUE NOT NULL, WHO TEXT, TIEMPO BIGINT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS NOEXPIRE (NOMBRE TEXT UNIQUE NOT NULL COLLATE NOCASE, WHO TEXT, TIEMPO INT );";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "NOEXPIRE") << std::endl;
	}

	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS SUSPEND (NICK VARCHAR(255) UNIQUE NOT NULL, MOTIVO TEXT, WHO TEXT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS SUSPEND (NICK TEXT UNIQUE NOT NULL COLLATE NOCASE, MOTIVO TEXT, WHO TEXT );";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "SUSPEND") << std::endl;
	}

	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS IPVIRTUAL (NICK VARCHAR(255) UNIQUE NOT NULL, LASTCHANGE INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS IPVIRTUAL (NICK TEXT UNIQUE NOT NULL COLLATE NOCASE, LASTCHANGE INT );";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "IPVIRTUAL") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS PATHS (OWNER TEXT, PATH VARCHAR(255) UNIQUE NOT NULL );";
	else
		sql = "CREATE TABLE IF NOT EXISTS PATHS (OWNER TEXT COLLATE NOCASE, PATH TEXT UNIQUE NOT NULL COLLATE NOCASE );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "PATHS") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS REQUEST (OWNER VARCHAR(255) UNIQUE NOT NULL, PATH TEXT, TIME INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS REQUEST (OWNER TEXT UNIQUE NOT NULL COLLATE NOCASE, PATH TEXT COLLATE NOCASE, TIME INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "REQUEST") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CMODES (CANAL VARCHAR(255) UNIQUE NOT NULL, FLOOD INT DEFAULT 0, ONLYREG INT DEFAULT 0, AUTOVOICE INT DEFAULT 0, MODERATED INT DEFAULT 0, ONLYSECURE INT DEFAULT 0, NONICKCHANGE INT DEFAULT 0, ONLYWEB INT DEFAULT 0, COUNTRY TEXT, ONLYACCESS INT DEFAULT 0 );";
	else
		sql = "CREATE TABLE IF NOT EXISTS CMODES (CANAL TEXT UNIQUE NOT NULL COLLATE NOCASE, FLOOD INT, ONLYREG INT, AUTOVOICE INT, MODERATED INT, ONLYSECURE INT, NONICKCHANGE INT, ONLYWEB INT, COUNTRY TEXT, ONLYACCESS INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "CMODES") << std::endl;
	}
	// Opciones TOPICLOCK, SECURE, SECUREOPS y SECUREVOICES: se añaden a las bases ya existentes
	for (const char *col : {"TOPICLOCK", "SECURE", "SECUREOPS", "SECUREVOICES", "KEEPTOPIC", "DEFTOPIC", "PRIVATE", "SECUREHALFOPS", "DEBUG", "AUTOLIMIT"}) {
		bool existe = false;
		if (config["database"]["type"].as<std::string>() == "sqlite3")
			existe = DB::SQLiteReturnInt(std::string("SELECT COUNT(*) FROM pragma_table_info('CMODES') WHERE name='") + col + "';") > 0;
		if (existe == false)
			DB::SQLiteNoReturn(std::string("ALTER TABLE CMODES ADD COLUMN ") + col + " INT DEFAULT 0;");
	}
	// Datos de texto de cada canal (DESC, URL, EMAIL, ENTRYMSG, SUCCESSOR)
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CHANINFO (CANAL VARCHAR(255) NOT NULL, CAMPO VARCHAR(32) NOT NULL, VALOR TEXT, UNIQUE KEY (CANAL, CAMPO));";
	else
		sql = "CREATE TABLE IF NOT EXISTS CHANINFO (CANAL TEXT NOT NULL COLLATE NOCASE, CAMPO TEXT NOT NULL, VALOR TEXT, UNIQUE (CANAL, CAMPO));";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "CHANINFO") << std::endl;
	}
	// Datos extra de cada nick (PRIVATE, QUIT, FIRMA, TLF, SWHOIS, LASTQUIT), marcas de IRCops y nicks prohibidos
	{
		const bool my = config["database"]["type"].as<std::string>() == "mysql";
		const char *t[] = {"NICKINFO", "NICKMARCAS", "NICKFORBID"};
		std::string q[3];
		q[0] = my ? "CREATE TABLE IF NOT EXISTS NICKINFO (NICK VARCHAR(255) NOT NULL, CAMPO VARCHAR(32) NOT NULL, VALOR TEXT, UNIQUE KEY (NICK, CAMPO));"
		          : "CREATE TABLE IF NOT EXISTS NICKINFO (NICK TEXT NOT NULL COLLATE NOCASE, CAMPO TEXT NOT NULL, VALOR TEXT, UNIQUE (NICK, CAMPO));";
		q[1] = my ? "CREATE TABLE IF NOT EXISTS NICKMARCAS (NICK VARCHAR(255) NOT NULL, TIEMPO BIGINT, WHO TEXT, TEXTO TEXT);"
		          : "CREATE TABLE IF NOT EXISTS NICKMARCAS (NICK TEXT NOT NULL COLLATE NOCASE, TIEMPO INT, WHO TEXT, TEXTO TEXT);";
		q[2] = my ? "CREATE TABLE IF NOT EXISTS NICKFORBID (NICK VARCHAR(255) UNIQUE NOT NULL, WHO TEXT, MOTIVO TEXT, TIEMPO BIGINT);"
		          : "CREATE TABLE IF NOT EXISTS NICKFORBID (NICK TEXT UNIQUE NOT NULL COLLATE NOCASE, WHO TEXT, MOTIVO TEXT, TIEMPO INT);";
		for (int i = 0; i < 3; i++)
			if (DB::SQLiteNoReturn(q[i]) == false)
				std::cout << Utils::make_string("", "Error at create the database %s.", t[i]) << std::endl;
	}
	// MemoServ: memos a nicks y canales, y lista de nicks bloqueados por cada usuario (NOMEMOS)
	{
		const bool my = config["database"]["type"].as<std::string>() == "mysql";
		const char *t[] = {"MEMOS", "MEMOIGNORE"};
		std::string q[2];
		q[0] = my ? "CREATE TABLE IF NOT EXISTS MEMOS (DEST VARCHAR(255) NOT NULL, SENDER VARCHAR(255), TIEMPO BIGINT, LEIDO INT DEFAULT 0, TEXTO TEXT);"
		          : "CREATE TABLE IF NOT EXISTS MEMOS (DEST TEXT NOT NULL COLLATE NOCASE, SENDER TEXT, TIEMPO INT, LEIDO INT DEFAULT 0, TEXTO TEXT);";
		q[1] = my ? "CREATE TABLE IF NOT EXISTS MEMOIGNORE (NICK VARCHAR(255) NOT NULL, IGNORADO VARCHAR(255) NOT NULL, UNIQUE KEY (NICK, IGNORADO));"
		          : "CREATE TABLE IF NOT EXISTS MEMOIGNORE (NICK TEXT NOT NULL COLLATE NOCASE, IGNORADO TEXT NOT NULL COLLATE NOCASE, UNIQUE (NICK, IGNORADO));";
		for (int i = 0; i < 2; i++)
			if (DB::SQLiteNoReturn(q[i]) == false)
				std::cout << Utils::make_string("", "Error at create the database %s.", t[i]) << std::endl;
	}
	// WHOWAS: ultimas conexiones de cada nick (local a este servidor)
	{
		const bool my = config["database"]["type"].as<std::string>() == "mysql";
		std::string q = my ? "CREATE TABLE IF NOT EXISTS WHOWAS (NICK VARCHAR(255) NOT NULL, IDENT TEXT, HOST TEXT, REALIP TEXT, REALNAME TEXT, SERVER TEXT, TIEMPO BIGINT);"
		                   : "CREATE TABLE IF NOT EXISTS WHOWAS (NICK TEXT NOT NULL COLLATE NOCASE, IDENT TEXT, HOST TEXT, REALIP TEXT, REALNAME TEXT, SERVER TEXT, TIEMPO INT);";
		if (DB::SQLiteNoReturn(q) == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "WHOWAS") << std::endl;
	}
	// Niveles de acceso por canal (LEVELS) y canales prohibidos (FORBID)
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CHANLEVELS (CANAL VARCHAR(255) NOT NULL, OPCION VARCHAR(32) NOT NULL, NIVEL INT, UNIQUE KEY (CANAL, OPCION));";
	else
		sql = "CREATE TABLE IF NOT EXISTS CHANLEVELS (CANAL TEXT NOT NULL COLLATE NOCASE, OPCION TEXT NOT NULL, NIVEL INT, UNIQUE (CANAL, OPCION));";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "CHANLEVELS") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS CHANFORBID (CANAL VARCHAR(255) UNIQUE NOT NULL, WHO TEXT, MOTIVO TEXT, TIEMPO INT);";
	else
		sql = "CREATE TABLE IF NOT EXISTS CHANFORBID (CANAL TEXT UNIQUE NOT NULL COLLATE NOCASE, WHO TEXT COLLATE NOCASE, MOTIVO TEXT, TIEMPO INT);";
	if (DB::SQLiteNoReturn(sql) == false) {
		std::cout << Utils::make_string("", "Error at create the database %s.", "CHANFORBID") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS SPAM (MASK VARCHAR(255) UNIQUE NOT NULL, WHO TEXT, MOTIVO TEXT, TARGET TEXT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS SPAM (MASK TEXT UNIQUE NOT NULL COLLATE NOCASE, WHO TEXT COLLATE NOCASE, MOTIVO TEXT, TARGET TEXT COLLATE NOCASE );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "SPAM") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS OPERS (NICK VARCHAR(255) UNIQUE NOT NULL, OPERBY TEXT, TIEMPO INT, RANK VARCHAR(10) DEFAULT 'OPER' );";
	else
		sql = "CREATE TABLE IF NOT EXISTS OPERS (NICK TEXT UNIQUE NOT NULL COLLATE NOCASE, OPERBY TEXT COLLATE NOCASE, TIEMPO INT, RANK TEXT DEFAULT 'OPER' );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "OPERS") << std::endl;
	}
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS EXCEPTIONS (IP TEXT, OPTION TEXT, VALUE TEXT, ADDED TEXT, DATE INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS EXCEPTIONS (IP TEXT, OPTION TEXT, VALUE TEXT, ADDED TEXT COLLATE NOCASE, DATE INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "EXCEPTIONS") << std::endl;
	}
	// CLoNeS guarda las ilines (OPTION='clon') aqui: EXPIRES = 0 es permanente, si no, la fecha de caducidad
	{
		const bool my = config["database"]["type"].as<std::string>() == "mysql";
		const std::string cuenta = my ? "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='EXCEPTIONS' AND COLUMN_NAME='EXPIRES';"
		                              : "SELECT COUNT(*) FROM pragma_table_info('EXCEPTIONS') WHERE name='EXPIRES';";
		if (DB::SQLiteReturnInt(cuenta) == 0 && DB::SQLiteNoReturn(my ? "ALTER TABLE EXCEPTIONS ADD COLUMN EXPIRES BIGINT DEFAULT 0;" : "ALTER TABLE EXCEPTIONS ADD COLUMN EXPIRES INT DEFAULT 0;") == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "EXCEPTIONS") << std::endl;
		// NICK = dueño de la iline (vacio en las antiguas, que siguen funcionando por IP)
		const std::string cuentaN = my ? "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='EXCEPTIONS' AND COLUMN_NAME='NICK';"
		                               : "SELECT COUNT(*) FROM pragma_table_info('EXCEPTIONS') WHERE name='NICK';";
		if (DB::SQLiteReturnInt(cuentaN) == 0 && DB::SQLiteNoReturn(my ? "ALTER TABLE EXCEPTIONS ADD COLUMN NICK VARCHAR(255) DEFAULT '';" : "ALTER TABLE EXCEPTIONS ADD COLUMN NICK TEXT DEFAULT '';") == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "EXCEPTIONS") << std::endl;
	}
	
	if (config["database"]["type"].as<std::string>() == "mysql")
		sql = "CREATE TABLE IF NOT EXISTS TGLINE (IP VARCHAR(255) UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT, TIME INT, EXPIRE INT );";
	else
		sql = "CREATE TABLE IF NOT EXISTS TGLINE (IP TEXT UNIQUE NOT NULL, MOTIVO  TEXT, NICK TEXT COLLATE NOCASE, TIME INT, EXPIRE INT );";
    if (DB::SQLiteNoReturn(sql) == false) {
    	std::cout << Utils::make_string("", "Error at create the database %s.", "TGLINE") << std::endl;
	}

	// SpamServ (antispam por canal): configuracion, palabras prohibidas / excepciones y cuentas de confianza
	{
		const bool my = config["database"]["type"].as<std::string>() == "mysql";
		const std::string num = my ? "BIGINT" : "INT";
		sql = my ? "CREATE TABLE IF NOT EXISTS SPAMSERV (CANAL VARCHAR(255) UNIQUE NOT NULL, FLAGS INT, INFO TEXT, EXC INT, EXCSPAM INT, EXCADV INT, EXCBAD INT, EXCCAPS INT, EXCFLOOD INT, CAPSMIN INT, CAPSPCT INT, SUSPEND " + num + ", REGISTERED " + num + ", REGBY TEXT );"
		         : "CREATE TABLE IF NOT EXISTS SPAMSERV (CANAL TEXT UNIQUE NOT NULL COLLATE NOCASE, FLAGS INT, INFO TEXT, EXC INT, EXCSPAM INT, EXCADV INT, EXCBAD INT, EXCCAPS INT, EXCFLOOD INT, CAPSMIN INT, CAPSPCT INT, SUSPEND INT, REGISTERED INT, REGBY TEXT COLLATE NOCASE );";
		if (DB::SQLiteNoReturn(sql) == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "SPAMSERV") << std::endl;
		sql = my ? "CREATE TABLE IF NOT EXISTS SPAMWORDS (CANAL VARCHAR(255) NOT NULL, TIPO VARCHAR(8) NOT NULL, PALABRA VARCHAR(255) NOT NULL );"
		         : "CREATE TABLE IF NOT EXISTS SPAMWORDS (CANAL TEXT NOT NULL COLLATE NOCASE, TIPO TEXT NOT NULL, PALABRA TEXT NOT NULL );";
		if (DB::SQLiteNoReturn(sql) == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "SPAMWORDS") << std::endl;
		sql = my ? "CREATE TABLE IF NOT EXISTS SPAMTRUST (CUENTA VARCHAR(255) NOT NULL, CANAL VARCHAR(255) NOT NULL, ISSUER TEXT, FECHA " + num + " );"
		         : "CREATE TABLE IF NOT EXISTS SPAMTRUST (CUENTA TEXT NOT NULL COLLATE NOCASE, CANAL TEXT NOT NULL COLLATE NOCASE, ISSUER TEXT COLLATE NOCASE, FECHA INT );";
		if (DB::SQLiteNoReturn(sql) == false)
			std::cout << Utils::make_string("", "Error at create the database %s.", "SPAMTRUST") << std::endl;
	}

	return;
}

// ---------------------------------------------------------------------------------------------------
// Conexion MySQL reutilizada por hilo.
// Antes cada consulta abria una conexion nueva (conectar + autenticar + ping + consulta + cerrar): con la base de
// datos en otro VPS eran ~2 idas y vueltas por consulta. Ahora cada hilo conserva su conexion y paga 1 por consulta.
// - Un hilo nunca comparte su conexion con otro, asi que no hace falta cerrojo y no se mezclan resultados.
// - Si lleva 10 s sin usarse se comprueba con un ping (autoreconnect la rehace sola si el servidor la cerro).
// - Un error de la sentencia (tabla, sintaxis, clave duplicada: codigo < 2000) no tira la conexion.
// - Un error de conexion (codigo >= 2000) la tira; si era una reutilizada se reintenta UNA vez con una nueva.
//   Las escrituras solo se reintentan con 2006 (el servidor ya habia cerrado la conexion), nunca tras una caida
//   a mitad de consulta (2013), para no ejecutarlas dos veces.
namespace {
	struct ConexionHilo {
		std::unique_ptr<mysql::connection> con;
		std::chrono::steady_clock::time_point ultimo;
		~ConexionHilo() { con.reset(); mysql_thread_end(); }
	};
	thread_local ConexionHilo conexionHilo;
}

// Devuelve la conexion de este hilo, abriendola si hace falta. 'nueva' = se ha abierto en esta llamada.
static mysql::connection *ConexionMySQL(bool &nueva) {
	nueva = false;
	ConexionHilo &h = conexionHilo;
	const auto ahora = std::chrono::steady_clock::now();
	if (h.con && h.con->connected()) {
		if (ahora - h.ultimo < std::chrono::seconds(10) || h.con->is_open()) {
			h.ultimo = ahora;
			return h.con.get();
		}
	}
	h.con.reset();
	std::unique_ptr<mysql::connection> c(new mysql::connection());
	if (!c->open(DB::initSQL()))
		return nullptr;
	h.con = std::move(c);
	h.ultimo = ahora;
	nueva = true;
	return h.con.get();
}

template <typename R, typename F>
static R ConsultaMySQL(F consulta, R vacio, bool escritura) {
	for (int intento = 0; intento < 2; intento++) {
		bool nueva = false;
		mysql::connection *c = ConexionMySQL(nueva);
		if (c == nullptr)
			return vacio;
		try {
			return consulta(*c);
		} catch (const mysql::mysql_exception &e) {
			const unsigned int n = e.error_number();
			if (n != 0 && n < 2000)
				return vacio;			// error de la sentencia: la conexion sigue siendo buena
			conexionHilo.con.reset();
			if (nueva || (escritura && n != 2006))
				return vacio;
		} catch (...) {
			conexionHilo.con.reset();
			if (nueva || escritura)
				return vacio;
		}
	}
	return vacio;
}

// ---------------------------------------------------------------------------------------------------
// Precarga: las lecturas independientes de un evento (aceptar, NICK, JOIN) en UNA ida y vuelta.
// Con la base de datos en otro VPS cada lectura cuesta una ida y vuelta (~55 ms) y, con el cerrojo global del
// protocolo, esa espera congela a todos los usuarios del servidor. Aqui se lanzan todas juntas (varias sentencias en
// una) antes de tomar el cerrojo; despues el codigo de siempre pide sus consultas una a una y las contesta el almacen.
// - Las sentencias deben ser IDENTICAS (byte a byte) a las que construye services.cpp/staffrank.h; si alguna no
//   coincide solo se pierde la ventaja (se consulta como antes), nunca se devuelve un dato incorrecto.
// - Los valores que se meten en el SQL (nick, ip, canal) se validan aqui con una lista blanca estricta: no entra ni una
//   comilla, y por tanto no hay inyeccion posible aunque esta conexion admita varias sentencias.
// - El almacen es del hilo y se vacia al salir del ambito y en cuanto este hilo escribe en la base de datos.
namespace {
	typedef std::vector<std::vector<std::string> > Filas;
	thread_local std::unordered_map<std::string, Filas> precarga;
	thread_local ConexionHilo conexionMulti;			// conexion con CLIENT_MULTI_STATEMENTS, solo para la precarga

	bool ValorSeguro(const std::string &v, size_t maximo, const char *extra) {
		if (v.empty() || v.size() > maximo)
			return false;
		for (unsigned char c : v)
			if (!(isalnum(c) || (c != 0 && strchr(extra, c) != nullptr)))
				return false;
		return true;
	}
	std::string Celda(const Filas &f) { return (f.empty() || f[0].empty()) ? std::string() : f[0][0]; }	// celda vacia = sin dato
}

namespace { thread_local int precargaProfundidad = 0; }
// User::Parse se llama a si mismo (p. ej. el MOTD al registrarse): solo el ambito mas externo vacia el almacen.
DB::PrecargaAlcance::PrecargaAlcance() { precargaProfundidad++; }
DB::PrecargaAlcance::~PrecargaAlcance() { if (--precargaProfundidad <= 0) { precargaProfundidad = 0; precarga.clear(); } }
void DB::PrecargaLimpiar() { precarga.clear(); }

static void Precargar(const std::vector<std::string> &consultas) {
	if (consultas.empty() || config["database"]["type"].as<std::string>() != "mysql")
		return;
	ConexionHilo &h = conexionMulti;
	const auto ahora = std::chrono::steady_clock::now();
	if (!(h.con && h.con->connected() && (ahora - h.ultimo < std::chrono::seconds(10) || h.con->is_open()))) {
		h.con.reset();
		mysql::connect_options o = DB::initSQL();
		o.client_flag = CLIENT_MULTI_STATEMENTS;
		std::unique_ptr<mysql::connection> c(new mysql::connection());
		if (!c->open(o))
			return;
		h.con = std::move(c);
	}
	h.ultimo = ahora;
	std::string bloque;
	for (const std::string &q : consultas)
		bloque += q;
	MYSQL *m = h.con->get_raw_connection();
	if (mysql_real_query(m, bloque.c_str(), bloque.size()) != 0) {
		h.con.reset();
		return;
	}
	std::unordered_map<std::string, Filas> nuevo;
	size_t i = 0;
	int estado = 0;
	do {
		MYSQL_RES *r = mysql_store_result(m);
		Filas filas;
		if (r != nullptr) {
			const unsigned int nc = mysql_num_fields(r);
			while (MYSQL_ROW fila = mysql_fetch_row(r)) {
				unsigned long *lon = mysql_fetch_lengths(r);
				std::vector<std::string> v;
				for (unsigned int c = 0; c < nc; c++)
					v.push_back(fila[c] != nullptr ? std::string(fila[c], lon[c]) : std::string());
				filas.push_back(std::move(v));
			}
			mysql_free_result(r);
		} else if (mysql_field_count(m) != 0) {
			h.con.reset();					// error al leer este resultado: no nos fiamos de ninguno
			return;
		}
		if (i < consultas.size())
			nuevo[consultas[i]] = std::move(filas);
		i++;
		estado = mysql_next_result(m);
	} while (estado == 0);
	if (estado > 0) {						// alguna sentencia fallo: se descarta todo y se consulta como antes
		h.con.reset();
		return;
	}
	for (auto &kv : nuevo)
		precarga[kv.first] = std::move(kv.second);
}

// ---------------------------------------------------------------------------------------------------
// Cache de lecturas con caducidad corta (database: cache_ms en zeus.yaml; 0 o ausente = desactivada).
// Pensada para un servidor secundario con la base de datos en otro VPS: las comprobaciones que se repiten en cada
// mensaje a un canal (existe el canal, lista de SPAM, excepciones...) no vuelven a pagar una ida y vuelta de red
// mientras la entrada no caduque. Solo se guardan lecturas de la lista blanca de abajo (nunca NICKS, OPERS ni claves) y
// cualquier escritura de este proceso la vacia entera. Un cambio hecho por OTRO servidor tarda como mucho cache_ms en verse.
namespace {
	struct EntradaCache { Filas filas; std::chrono::steady_clock::time_point caduca; bool refrescando = false; };
	std::mutex cache_mtx;
	std::unordered_map<std::string, EntradaCache> cacheLecturas;
	std::atomic<int> cacheMsValor{-1};

	int CacheMs() {
		int v = cacheMsValor.load();
		if (v < 0) {
			v = 0;
			try {
				const YAML::Node bd = config["database"];		// lectura con Node const: no inserta claves ausentes
				const YAML::Node c = bd["cache_ms"];
				if (c.IsDefined() && c.IsScalar())
					v = std::max(0, std::min(60000, c.as<int>()));
			} catch (...) { v = 0; }
			cacheMsValor = v;
		}
		return v;
	}
	bool EsCacheable(const std::string &sql) {
		static const char *formas[] = {
			"SELECT MASK from SPAM WHERE TARGET LIKE ", "SELECT NOMBRE from CANALES WHERE NOMBRE=",
			"SELECT CANAL FROM CHANFORBID WHERE CANAL=", "SELECT VALUE from EXCEPTIONS WHERE IP=",
			"SELECT COUNT(*) FROM CANALES;", "SELECT COUNT(*) FROM NICKS;", "SELECT NICKNAME from NICKS WHERE NICKNAME=" };
		for (const char *f : formas)
			if (sql.compare(0, strlen(f), f) == 0)
				return true;
		return false;
	}
	void CacheVaciar() {
		std::lock_guard<std::mutex> g(cache_mtx);
		cacheLecturas.clear();
	}
}

// Lectura directa a la base de datos. false = error (no se guarda nada en ninguna cache).
static bool ConsultarFilas(const std::string &sql, Filas &filas) {
	std::pair<bool, Filas> r = ConsultaMySQL<std::pair<bool, Filas> >([&](mysql::connection &my) {
		auto res = my.query(sql.c_str());
		res.fetch();
		return std::make_pair(true, res.fetch_vector());
	}, std::make_pair(false, Filas()), false);
	if (r.first)
		filas = std::move(r.second);
	return r.first;
}

// Refresco en segundo plano de una entrada que acaba de caducar: quien la pidio ya recibio el dato anterior, asi que
// nadie espera la red. Un solo hilo, con su propia conexion.
namespace {
	std::mutex refr_mtx;
	std::condition_variable refr_cv;
	std::deque<std::string> refr_cola;
	bool refr_hilo = false;

	void HiloRefresco() {
		for (;;) {
			std::string sql;
			{
				std::unique_lock<std::mutex> l(refr_mtx);
				refr_cv.wait(l, [] { return !refr_cola.empty(); });
				sql = std::move(refr_cola.front());
				refr_cola.pop_front();
			}
			Filas f;
			const bool ok = ConsultarFilas(sql, f);
			std::lock_guard<std::mutex> g(cache_mtx);
			auto it = cacheLecturas.find(sql);
			if (it != cacheLecturas.end()) {
				if (ok) {
					it->second.filas = std::move(f);
					it->second.caduca = std::chrono::steady_clock::now() + std::chrono::milliseconds(CacheMs());
				}
				it->second.refrescando = false;
			}
		}
	}
	void PedirRefresco(const std::string &sql) {
		std::lock_guard<std::mutex> l(refr_mtx);
		if (!refr_hilo) {
			refr_hilo = true;
			std::thread(HiloRefresco).detach();
		}
		refr_cola.push_back(sql);
		refr_cv.notify_one();
	}
}

// Lee 'sql' (almacen de precarga -> cache -> base de datos). false = error de base de datos (no se guarda nada).
// Una entrada de la cache caducada hace menos de 3 veces su duracion se sirve igualmente mientras se refresca aparte;
// pasado ese plazo (o si no existe) se espera a la base de datos.
static bool LeerFilas(const std::string &sql, Filas &filas) {
	{
		auto it = precarga.find(sql);
		if (it != precarga.end()) {
			filas = it->second;
			return true;
		}
	}
	const int ms = CacheMs();
	const bool usar = ms > 0 && EsCacheable(sql);
	if (usar) {
		bool sirvoViejo = false, refrescar = false;
		{
			std::lock_guard<std::mutex> g(cache_mtx);
			auto it = cacheLecturas.find(sql);
			if (it != cacheLecturas.end()) {
				const auto ahora = std::chrono::steady_clock::now();
				if (it->second.caduca > ahora || ahora - it->second.caduca < std::chrono::milliseconds(3 * ms)) {
					filas = it->second.filas;
					sirvoViejo = true;
					if (it->second.caduca <= ahora && !it->second.refrescando) {
						it->second.refrescando = true;
						refrescar = true;
					}
				}
			}
		}
		if (refrescar)
			PedirRefresco(sql);
		if (sirvoViejo)
			return true;
	}
	Filas f;
	if (!ConsultarFilas(sql, f))
		return false;
	if (usar) {
		std::lock_guard<std::mutex> g(cache_mtx);
		if (cacheLecturas.size() >= 4096)
			cacheLecturas.clear();
		cacheLecturas[sql] = EntradaCache{ f, std::chrono::steady_clock::now() + std::chrono::milliseconds(ms), false };
	}
	filas = std::move(f);
	return true;
}

void DB::PrecargaConexion(const std::string &ip) {
	if (!ValorSeguro(ip, 45, ".:"))
		return;
	Precargar({
		"SELECT IP from GLINE WHERE IP='" + ip + "';",
		"SELECT IP from TGLINE WHERE IP='" + ip + "';",
		"SELECT VALUE from EXCEPTIONS WHERE IP='" + ip + "' AND OPTION='geoip';"
	});
}

void DB::PrecargaNick(const std::string &nick, const std::string &host) {
	if (!ValorSeguro(nick, 40, "_-"))
		return;
	std::vector<std::string> q = {
		"SELECT MASK from SPAM WHERE TARGET LIKE '%n%';",
		"SELECT NICK FROM NICKFORBID WHERE NICK='" + nick + "';",
		"SELECT NICK FROM SUSPEND WHERE NICK='" + nick + "';",
		"SELECT PASS from NICKS WHERE NICKNAME='" + nick + "';",
		"SELECT NICKNAME from NICKS WHERE NICKNAME='" + nick + "';",
		"SELECT COUNT(*) FROM CANALES;",
		"SELECT COUNT(*) FROM NICKS;",
		"SELECT NICK from OPERS WHERE NICK='" + nick + "' AND COALESCE(RANK,'OPER') NOT IN ('PREOPER','BOT');",
		"SELECT NICK FROM OPERS WHERE NICK='" + nick + "' AND RANK='BOT';"
	};
	if (ValorSeguro(host, 45, ".:"))
		q.push_back("SELECT IP from SHUN WHERE IP='" + host + "';");
	Precargar(q);
}

void DB::PrecargaJoin(const std::string &host, const std::string &canales) {
	std::vector<std::string> q;
	size_t ini = 0;
	while (ini < canales.size() && q.size() < 20) {
		size_t fin = canales.find(',', ini);
		if (fin == std::string::npos)
			fin = canales.size();
		const std::string c = canales.substr(ini, fin - ini);
		ini = fin + 1;
		if (c.size() < 2 || c[0] != '#' || !ValorSeguro(c.substr(1), 49, "_-."))
			continue;
		q.push_back("SELECT CANAL FROM CHANFORBID WHERE CANAL='" + c + "';");
		q.push_back("SELECT NOMBRE from CANALES WHERE NOMBRE='" + c + "';");
	}
	if (q.empty())
		return;
	q.push_back("SELECT MASK from SPAM WHERE TARGET LIKE '%c%';");
	if (ValorSeguro(host, 45, ".:"))
		q.push_back("SELECT VALUE from EXCEPTIONS WHERE IP='" + host + "' AND OPTION='channel';");
	Precargar(q);
}

// ---------------------------------------------------------------------------------------------------
// Escrituras diferidas: el historial WHOWAS (un INSERT y un DELETE en cada QUIT) no es critico y cada escritura remota
// costaria una ida y vuelta DENTRO del cerrojo global (una caida masiva de usuarios serian segundos de servidor
// congelado). Se encolan y las ejecuta un hilo aparte, en orden, con su propia conexion.
namespace {
	std::mutex difer_mtx;
	std::condition_variable difer_cv;
	std::deque<std::string> difer_cola;
	bool difer_hilo = false;

	bool EsDiferible(const std::string &sql) {
		return sql.compare(0, 18, "INSERT INTO WHOWAS") == 0 || sql.compare(0, 18, "DELETE FROM WHOWAS") == 0;
	}
	void HiloDiferidas() {
		for (;;) {
			std::string sql;
			{
				std::unique_lock<std::mutex> l(difer_mtx);
				difer_cv.wait(l, [] { return !difer_cola.empty(); });
				sql = std::move(difer_cola.front());
				difer_cola.pop_front();
			}
			ConsultaMySQL<bool>([&](mysql::connection &my) { my.exec(sql.c_str()); return true; }, false, true);
		}
	}
	void Diferir(const std::string &sql) {
		std::lock_guard<std::mutex> l(difer_mtx);
		if (!difer_hilo) {
			difer_hilo = true;
			std::thread(HiloDiferidas).detach();
		}
		if (difer_cola.size() >= 10000)
			difer_cola.pop_front();			// base de datos caida: se descarta lo mas antiguo en vez de crecer sin limite
		difer_cola.push_back(sql);
		difer_cv.notify_one();
	}
}

std::string DB::SQLiteReturnString (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql") {
		{ auto it = precarga.find(sql); if (it != precarga.end()) return Celda(it->second); }
		if (CacheMs() > 0 && EsCacheable(sql)) { Filas f; return LeerFilas(sql, f) ? Celda(f) : std::string(); }
		return ConsultaMySQL<std::string>([&](mysql::connection &my) {
			return my.query(sql.c_str()).get_value<std::string>();
		}, std::string(), false);
	} else {
		try {
			sqlite::sqlite db("zeus.db", true);
			sqlite::statement_ptr s = db.get_statement();
			s->set_sql(sql.c_str());
			s->prepare();
			s->step();
			return s->get_text(0);
		} catch (...) {
			return "";
		}
	}
}

std::vector<std::vector<std::string> > DB::SQLiteReturnVectorVector (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql") {
		{ auto it = precarga.find(sql); if (it != precarga.end()) return it->second; }
		if (CacheMs() > 0 && EsCacheable(sql)) { Filas f; LeerFilas(sql, f); return f; }
		return ConsultaMySQL<std::vector<std::vector<std::string> > >([&](mysql::connection &my) {
			auto res = my.query(sql.c_str());
			res.fetch();
			return res.fetch_vector();
		}, std::vector<std::vector<std::string> >(), false);
	} else {
		try {
			std::vector<std::vector<std::string> > resultados;
			sqlite::sqlite db("zeus.db", true);
			sqlite::statement_ptr s = db.get_statement();
			s->set_sql(sql.c_str());
			s->prepare();
			while(s->step())
			{
				std::vector<std::string> values;
				for(int col = 0; col < s->get_columns(); col++)
				{
					values.push_back(std::string(s->get_text(col)));
				}
				resultados.push_back(values);
			}
			return resultados;
		} catch (...) {
			std::vector<std::vector<std::string> > resultados;
			return resultados;
		}
	}
}

std::vector <std::string> DB::SQLiteReturnVector (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql") {
		if (precarga.find(sql) != precarga.end() || (CacheMs() > 0 && EsCacheable(sql))) {
			Filas f;
			std::vector <std::string> r;
			if (LeerFilas(sql, f)) {
				std::string dato;			// igual que el bucle de abajo: una celda vacia conserva el dato anterior
				for (const auto &fila : f) {
					if (!fila.empty() && !fila[0].empty())
						dato = fila[0];
					r.push_back(dato);
				}
			}
			return r;
		}
		return ConsultaMySQL<std::vector <std::string> >([&](mysql::connection &my) {
			std::vector <std::string> resultados;
			auto res = my.query(sql.c_str());
			std::string dato;
			while (!res.eof()) {
				res.fetch(dato);
				resultados.push_back(dato);
				res.next();
			}
			return resultados;
		}, std::vector <std::string>(), false);
	} else {
		try {
			std::vector <std::string> resultados;
			sqlite::sqlite db("zeus.db", true);
			sqlite::statement_ptr s = db.get_statement();
			s->set_sql(sql.c_str());
			s->prepare();
			while(s->step())
			{
				resultados.push_back(std::string(s->get_text(0)));
			}
			return resultados;
		} catch (...) {
			std::vector <std::string> resultados;
			return resultados;
		}
	}
	std::vector <std::string> resultados;
	return resultados;
}

int DB::SQLiteReturnInt (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql") {
		if (precarga.find(sql) != precarga.end() || (CacheMs() > 0 && EsCacheable(sql))) {
			Filas f;
			if (!LeerFilas(sql, f))
				return 0;
			try { return std::stoi(Celda(f)); } catch (...) { return 0; }
		}
		return ConsultaMySQL<int>([&](mysql::connection &my) {
			return my.query(sql.c_str()).get_value<int>();
		}, 0, false);
	} else {
		try {
			sqlite::sqlite db("zeus.db", true);
			sqlite::statement_ptr s = db.get_statement();
			s->set_sql(sql.c_str());
			s->prepare();
			s->step();
			return s->get_int(0);
		} catch (...) {
			return 0;
		}
	}
}
bool DB::SQLiteNoReturn (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql" && EsDiferible(sql)) {
		Diferir(sql);
		return true;			// WHOWAS no afecta a nada de lo precargado ni cacheado
	}
	precarga.clear();			// una escritura puede cambiar lo precargado
	CacheVaciar();
	if (config["database"]["type"].as<std::string>() == "mysql") {
		return ConsultaMySQL<bool>([&](mysql::connection &my) {
			my.exec(sql.c_str());
			return true;
		}, false, true);
	} else {
		try {
			sqlite::sqlite db("zeus.db", false);
			sqlite::statement_ptr s = db.get_statement();
			s->set_sql(sql.c_str());
			s->exec();
			s->reset();
			return true;
		} catch (...) {
			return false;
		}
	}
}
