#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>

#ifndef IDASQL_MAIN_THREAD_DEADLINE_MOCK_IDA
#include <kernwin.hpp>
#endif

namespace idasql {

struct MainThreadBudget {
    std::chrono::milliseconds deadline;
    std::chrono::milliseconds probe;
};

inline MainThreadBudget compute_main_thread_budget(int64_t wait_ms) {
    if (wait_ms <= 0) wait_ms = 10000;
    const int64_t clamped_wait = std::clamp<int64_t>(wait_ms, 200, 3600 * 1000);
    const int64_t reserve = std::min<int64_t>(1200, (clamped_wait * 4) / 10);
    const int64_t total = std::max<int64_t>(100, clamped_wait - reserve);
    const int64_t probe = std::clamp<int64_t>(total / 3, 50, 300);
    const int64_t deadline = std::max<int64_t>(50, total - probe);
    return {std::chrono::milliseconds(deadline), std::chrono::milliseconds(probe)};
}

class MainThreadCalls {
public:
    enum class Outcome {
        ran,
        dialog,
        busy,
        closing,
    };

    Outcome run(std::function<void()> work, std::chrono::milliseconds deadline,
                std::chrono::milliseconds probe_deadline = std::chrono::milliseconds(300)) {
        const std::shared_ptr<State> st = post(std::move(work), MFF_WRITE);
        if (wait(st, deadline)) return finish(st);
        if (st->id > 0 && cancel_exec_request(st->id)) {
            forget(st);
            return probe_main_thread(probe_deadline);
        }
        wait(st, std::chrono::milliseconds::max());
        return finish(st);
    }

    void cancel_all() {
        std::lock_guard<std::mutex> lock(m_);
        closed_ = true;
        for (auto& [id, st] : pending_) {
            if (!cancel_exec_request(id)) continue;
            std::lock_guard<std::mutex> sl(st->m);
            st->cancelled = true;
            st->cv.notify_all();
        }
        pending_.clear();
    }

private:
    struct State {
        std::mutex m;
        std::condition_variable cv;
        bool done = false;
        bool cancelled = false;
        bool refused = false;
        int id = 0;
    };

    struct Request : public exec_request_t {
        std::shared_ptr<State> st;
        std::function<void()> work;
        ssize_t idaapi execute() override {
            struct DoneGuard {
                Request* self;
                ~DoneGuard() {
                    std::shared_ptr<State> state = std::move(self->st);
                    delete self;
                    if (state) {
                        {
                            std::lock_guard<std::mutex> lock(state->m);
                            state->done = true;
                        }
                        state->cv.notify_all();
                    }
                }
            } guard{this};
            if (work) {
                try {
                    work();
                } catch (...) {
                }
            }
            return 0;
        }
    };

    std::shared_ptr<State> post(std::function<void()> work, int flags) {
        auto st = std::make_shared<State>();
        std::lock_guard<std::mutex> lock(m_);
        if (closed_) {
            st->cancelled = true;
            return st;
        }
        auto* req = new Request;
        req->st = st;
        req->work = std::move(work);
        const ssize_t id = execute_sync(*req, flags | MFF_NOWAIT);
        if (id <= 0) {
            delete req;
            st->refused = true;
            return st;
        }
        st->id = static_cast<int>(id);
        pending_[st->id] = st;
        return st;
    }

    static bool wait(const std::shared_ptr<State>& st, std::chrono::milliseconds for_ms) {
        std::unique_lock<std::mutex> lock(st->m);
        const auto ready = [&st] { return st->done || st->cancelled || st->refused; };
        if (for_ms == std::chrono::milliseconds::max()) {
            st->cv.wait(lock, ready);
            return true;
        }
        return st->cv.wait_for(lock, for_ms, ready);
    }

    Outcome finish(const std::shared_ptr<State>& st) {
        if (st->id > 0) forget(st);
        std::lock_guard<std::mutex> lock(st->m);
        if (st->done) return Outcome::ran;
        if (st->cancelled) return Outcome::closing;
        return Outcome::busy;
    }

    void forget(const std::shared_ptr<State>& st) {
        std::lock_guard<std::mutex> lock(m_);
        pending_.erase(st->id);
    }

    Outcome probe_main_thread(std::chrono::milliseconds probe_deadline) {
        const std::shared_ptr<State> st = post(nullptr, MFF_FAST);
        if (wait(st, probe_deadline)) {
            const Outcome out = finish(st);
            return out == Outcome::ran ? Outcome::dialog : out;
        }
        if (st->id > 0 && cancel_exec_request(st->id)) {
            forget(st);
            return Outcome::busy;
        }
        wait(st, std::chrono::milliseconds::max());
        const Outcome out = finish(st);
        return out == Outcome::ran ? Outcome::dialog : out;
    }

    std::mutex m_;
    std::map<int, std::shared_ptr<State>> pending_;
    bool closed_ = false;
};

}
