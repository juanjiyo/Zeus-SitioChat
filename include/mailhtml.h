#pragma once

#include <string>

// Piezas de HTML para los correos de Zeus. Todo lo que viene de fuera se escapa con HtmlEsc.
inline std::string HtmlEsc(const std::string &s) {
	std::string o;
	for (char c : s) {
		switch (c) {
			case '&': o += "&amp;"; break;
			case '<': o += "&lt;"; break;
			case '>': o += "&gt;"; break;
			case '"': o += "&quot;"; break;
			case '\'': o += "&#39;"; break;
			default: o += c;
		}
	}
	return o;
}

inline std::string HtmlP(const std::string &texto, bool gris = false) {
	return std::string("<p style=\"box-sizing:border-box;margin:0 0 10px") + (gris ? ";color:#777" : "") + "\">" + (gris ? "<i>" : "") + texto + (gris ? "</i>" : "") + "</p>\r\n";
}

inline std::string HtmlCaja(const std::string &contenido) {
	return "<div style=\"box-sizing:border-box;margin-bottom:20px;background-color:#fff;border:1px solid #ddd;border-radius:4px\">"
		"<div style=\"box-sizing:border-box;padding:15px;font-family:Consolas,Menlo,monospace\">" + contenido + "</div></div>\r\n";
}

inline std::string HtmlInicio() {
	return "<div style=\"box-sizing:border-box;margin:0;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.42857143;color:#333;background-color:#fff\">\r\n";
}

inline std::string HtmlRaya() {
	return "<hr style=\"height:0;box-sizing:content-box;margin-top:20px;margin-bottom:20px;border:0;border-top:1px solid #eee\">\r\n";
}

inline std::string HtmlEnlace(const std::string &url) {
	return "<a href=\"" + HtmlEsc(url) + "\" style=\"color:#337ab7;text-decoration:none\">" + HtmlEsc(url) + "</a>";
}
