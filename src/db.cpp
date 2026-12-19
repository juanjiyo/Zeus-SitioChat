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
	
	return;
}

std::string DB::SQLiteReturnString (std::string sql) {
	if (config["database"]["type"].as<std::string>() == "mysql") {
		try {
			mysql::connection my{ DB::initSQL() };
			if (!my)
				return "";
			return my.query(sql.c_str()).get_value<std::string>();
		} catch (...) {
			return "";
		}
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
		try {
			std::vector<std::vector<std::string> > resultados;
			mysql::connection my{ DB::initSQL() };
			if (!my)
				return resultados;
			auto res = my.query(sql.c_str());
			res.fetch();
			resultados = res.fetch_vector();
			return resultados;
		} catch (...) {
			std::vector<std::vector<std::string> > resultados;
			return resultados;
		}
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
		try {
			std::vector <std::string> resultados;
			mysql::connection my{ DB::initSQL() };
			if (!my)
				return resultados;
			auto res = my.query(sql.c_str());
			std::string dato;
			while (!res.eof()) {
				res.fetch(dato);
				resultados.push_back(dato);
				res.next();
			}
			return resultados;
		} catch (...) {
			std::vector <std::string> resultados;
			return resultados;
		}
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
		try {
			mysql::connection my{ DB::initSQL() };
			if (!my)
				return 0;
			return my.query(sql.c_str()).get_value<int>();
		} catch (...) {
			return 0;
		}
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
	if (config["database"]["type"].as<std::string>() == "mysql") {
		try {
			mysql::connection my{ DB::initSQL() };
			if (!my)
				return false;
			my.exec(sql.c_str());
			return true;
		} catch (...) {
			return false;
		}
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
