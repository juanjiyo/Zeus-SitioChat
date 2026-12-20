/*
 *
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 *
 */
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

#include "amqp.h"
#include "ProtoLock.h"
#include <proton/ssl.hpp>
#include "Server.h"
#include "Config.h"

bool AmqpTlsEnabled() {
	YAML::Node n = config["amqp"];
	return n && n["tls"] && n["tls"].as<bool>(false);
}

// Con tls: true, cada servidor presenta su certificado (cert + key) y exige el del otro,
// firmado por la CA indicada en "ca" (mTLS). Asi solo se enlazan servidores de confianza.
proton::connection_options AmqpTlsServerOptions() {
	YAML::Node n = config["amqp"];
	proton::ssl_certificate cert(n["cert"].as<std::string>(), n["key"].as<std::string>());
	proton::connection_options o;
	o.ssl_server_options(proton::ssl_server_options(cert, n["ca"].as<std::string>(), std::string(), proton::ssl::VERIFY_PEER));
	return o;
}

proton::connection_options AmqpTlsClientOptions() {
	YAML::Node n = config["amqp"];
	proton::ssl_certificate cert(n["cert"].as<std::string>(), n["key"].as<std::string>());
	// verify: peer (valida la cadena, vale con IPs) o name (ademas exige que el CN coincida con el host)
	proton::ssl::verify_mode vm = (n["verify"] && n["verify"].as<std::string>() == "name") ? proton::ssl::VERIFY_PEER_NAME : proton::ssl::VERIFY_PEER;
	proton::connection_options o;
	o.ssl_client_options(proton::ssl_client_options(cert, n["ca"].as<std::string>(), vm));
	return o;
}

void serveramqp::on_container_start(proton::container &c) {
	// Ventana de credito mayor que la de por defecto (10): con varios mensajes por conexion, cada viaje de red
	// admite mas mensajes y un BURST grande no tarda un viaje por cada diez.
	c.receiver_options(proton::receiver_options().credit_window(256));
	if (AmqpTlsEnabled())
		c.server_connection_options(AmqpTlsServerOptions());
	listener = c.listen(url);
}

// Comparacion en tiempo constante para la contraseña del enlace
static bool CT_Equal(const std::string &a, const std::string &b) {
	unsigned char diff = (a.size() != b.size());
	size_t n = a.size() < b.size() ? a.size() : b.size();
	for (size_t i = 0; i < n; i++)
		diff |= (unsigned char) (a[i] ^ b[i]);
	return diff == 0;
}

void serveramqp::on_message(proton::delivery &d, proton::message &m) {
	// Una entrega malformada o una excepcion al reenviar no debe escapar hacia
	// los hilos de proton: antes abortaba el proceso entero.
	try {
	PROTO_GUARD;   // antes de ServersLock (orden en ProtoLock.h)
	std::lock_guard<std::recursive_mutex> guard(ServersLock);
	std::string message = proton::get<std::string>(m.body());
	std::string sender = proton::get<std::string>(m.properties().get("sender"));
	std::string user = proton::get<std::string>(m.properties().get("user"));
	std::string pass = proton::get<std::string>(m.properties().get("pass"));
	Oper oper;
	
	if (sender.empty() == true) {
		d.reject();
		d.connection().close();
		oper.GlobOPs(Utils::make_string("", "Unknown server."));
		return;
	}
	if (Server::IsAServer(sender) == false) {
		d.reject();
		d.connection().close();
		oper.GlobOPs(Utils::make_string("", "The server %s is not present into config file.", sender.c_str()));
		return;
	}
	
	std::string localuser;
	std::string localpass;
	
	YAML::Node array = config["links"];
	for (YAML::const_iterator it = array.begin(); it != array.end(); ++it) {
		YAML::Node entry = *it;
		if (entry["ip"].as<std::string>() == OwnAMQP) {
			localuser = entry["username"].as<std::string>();
			localpass = entry["password"].as<std::string>();
		}			
	}
	
	if (user.empty() || pass.empty()) {
		d.reject();
		d.connection().close();
		oper.GlobOPs(Utils::make_string("", "The server handshake for %s is wrong: non existant user/pass.", sender.c_str()));
		return;
	}
	
	else if (user != localuser) {
		d.reject();
		d.connection().close();
		oper.GlobOPs(Utils::make_string("", "The server handshake for %s is wrong: wrong link-user.", sender.c_str()));
		return;
	} else if (CT_Equal(pass, localpass) == false) {
		d.reject();
		d.connection().close();
		oper.GlobOPs(Utils::make_string("", "The server handshake for %s is wrong: wrong link-pass.", sender.c_str()));
		return;
	}
	
	for (Server *srv : Server::snapshot()) {
		if (srv != nullptr)
			if (srv->ip == sender) {
				if (message == "BURST" && Server::IsConected(srv->ip) == true) {
					Server::SQUIT(srv->name, false, false);
					Server::sendBurst(srv);
				} else if (message == "BURST") {
					Server::sendBurst(srv);
				}
				srv->Parse(message);
				// La conexion la cierra el emisor al recibir el ultimo accept: puede mandar varios mensajes por conexion.
				d.accept();
				return;
			}
	}
	d.reject();
    d.connection().close();
	} catch (const std::exception &ex) {
		std::cout << "ERROR in QPID: " << ex.what() << std::endl;
		try {
			d.reject();
			d.connection().close();
		} catch (...) {}
	}
}

void serveramqp::on_transport_error(proton::transport &t) {
	// El par se ha ido o ha enviado basura: se cierra esa conexion y se sigue
	// escuchando. Antes el error subia al contenedor y lo tumbaba entero.
	std::cout << "QPID: transporte abortado: " << t.error().what() << std::endl;
	t.connection().close();
}

void serveramqp::on_error(const proton::error_condition &e) {
	std::cout << "QPID: error de enlace: " << e.what() << std::endl;
}
