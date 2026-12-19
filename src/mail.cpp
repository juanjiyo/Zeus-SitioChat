#include "mail.h"
#include "smtp.h"
#include "ZeusiRCd.h"
#include "Config.h"
#include "debugserv.h"

#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

namespace {

struct Job {
	Smtp::Settings settings;
	std::string to, subject, body, html;
	std::function<void(bool, const std::string &)> done;
};

struct Result {
	bool ok;
	std::string error, to;
	std::function<void(bool, const std::string &)> done;
};

std::mutex mtx;
std::condition_variable cv;
std::deque<Job> jobs;
std::vector<Result> results;
bool started = false;
const size_t MAX_PENDING = 20;

bool Read(Smtp::Settings &s) {
	YAML::Node n = config["mail"];
	if (!n || !n["enabled"] || n["enabled"].as<bool>(false) == false)
		return false;
	s.host = n["host"] ? n["host"].as<std::string>("") : "";
	s.port = n["port"] ? n["port"].as<int>(465) : 465;
	s.security = n["security"] ? n["security"].as<std::string>("tls") : "tls";
	s.verify = n["verify"] ? n["verify"].as<bool>(true) : true;
	s.user = n["user"] ? n["user"].as<std::string>("") : "";
	s.password = n["password"] ? n["password"].as<std::string>("") : "";
	s.from = n["from"] ? n["from"].as<std::string>("") : "";
	s.fromName = n["from_name"] ? n["from_name"].as<std::string>("") : "";
	return s.host.empty() == false && Smtp::ValidAddress(s.from);
}

void Worker() {
	for (;;) {
		Job j;
		{
			std::unique_lock<std::mutex> lk(mtx);
			cv.wait(lk, [] { return jobs.empty() == false; });
			j = std::move(jobs.front());
			jobs.pop_front();
		}
		std::string err;
		bool ok = Smtp::Send(j.settings, j.to, j.subject, j.body, err, j.html);
		std::lock_guard<std::mutex> lk(mtx);
		results.push_back(Result{ok, err, j.to, std::move(j.done)});
	}
}

} // namespace

bool Mail::Enabled() {
	Smtp::Settings s;
	return Read(s);
}

int Mail::NewPassInterval() {
	YAML::Node n = config["mail"];
	int v = (n && n["newpass_interval"]) ? n["newpass_interval"].as<int>(300) : 300;
	return v < 60 ? 60 : v;
}

bool Mail::Queue(const std::string &to, const std::string &subject, const std::string &body,
		std::function<void(bool, const std::string &)> done, const std::string &html) {
	Job j;
	if (Read(j.settings) == false || Smtp::ValidAddress(to) == false)
		return false;
	j.to = to;
	j.subject = subject;
	j.body = body;
	j.html = html;
	j.done = std::move(done);
	std::lock_guard<std::mutex> lk(mtx);
	if (jobs.size() >= MAX_PENDING)
		return false;
	if (started == false) {
		started = true;
		std::thread(Worker).detach();
	}
	jobs.push_back(std::move(j));
	cv.notify_one();
	return true;
}

void Mail::Tick() {
	std::vector<Result> r;
	{
		std::lock_guard<std::mutex> lk(mtx);
		r.swap(results);
	}
	for (auto &x : r) {
		DebugServ::say("MAIL", x.ok ? DebugServ::BLUE + "Correo enviado a" + DebugServ::C + " " + x.to
		                            : DebugServ::RED + "Fallo al enviar un correo a" + DebugServ::C + " " + x.to + ": " + x.error);
		if (x.done)
			x.done(x.ok, x.error);
	}
}
