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

#include "sqlite.h"
#include "mysql.h"

#include <string>
#include <vector>
#include "Server.h"

class Server;

class DB
{
  public:
	static mysql::connect_options initSQL();
	static void AlmacenaDB(std::string cadena);
	static std::string GetLastRecord ();
	static int LastInsert();
	static void IniciarDB();
	static std::string SQLiteReturnString (std::string sql);
	static int SQLiteReturnInt (std::string sql);
	static bool SQLiteNoReturn (std::string sql);
	static int Sync(Server *server, const std::string &id);
	static std::vector <std::string> SQLiteReturnVector (std::string sql);
	static std::vector<std::vector<std::string> > SQLiteReturnVectorVector (std::string sql);
	static std::string GenerateID();
	static bool EscapeChar(std::string cadena);

	// Precarga de consultas independientes (solo con MySQL): se lanzan JUNTAS, en una sola ida y vuelta, y sus
	// resultados quedan en un almacen del hilo hasta que sale del ambito PrecargaAlcance. Las funciones SQLiteReturn*
	// contestan desde el almacen si piden exactamente la misma sentencia; cualquier escritura lo vacia.
	// Se llama FUERA del cerrojo global del protocolo: asi la espera a una base de datos remota no congela a los demas.
	struct PrecargaAlcance { PrecargaAlcance(); ~PrecargaAlcance(); };	// anidable: solo el mas externo vacia el almacen
	static void PrecargaLimpiar();
	static void PrecargaConexion(const std::string &ip);                                  // al aceptar una conexion
	static void PrecargaNick(const std::string &nick, const std::string &host);           // al recibir NICK
	static void PrecargaJoin(const std::string &host, const std::string &canales);        // al recibir JOIN
};
