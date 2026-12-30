/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Manual operation of a coupler: for a limited time the chosen frame classes pass regardless of the filter
 *        table and the LCGRPCONFIG/LCCONFIG locks. Hop count, the run state and broadcasts keep their rules.
 * @details Started, ended and timed in the main loop; the routing path reads the pass flags, also in the receive context.
 */
class CouplerHandMode
{
  public:
    enum Scope : uint8_t
    {
        Off = 0,
        All = 1,       // group and individually addressed frames
        Group = 2,     // group frames
        Individual = 3 // individually addressed frames
    };

    enum Source : uint8_t
    {
        Button = 0,
        Web = 1,
        Console = 2
    };

    static constexpr uint32_t kMaxSeconds = 28800; // 8 h, the longest time the configuration offers

    /** @brief Sources for the trigger choice of the configuration: 0 button, 1 button and web, 2 all three; other values the button. */
    static uint8_t sourcesForLevel(uint8_t level) { return level == 2 ? 0x07 : level == 1 ? 0x03 : 0x01; }

    /** @brief Scope for the scope choice of the configuration: 0 all, 1 group, 2 individual; other values Off. */
    static Scope scopeForChoice(uint8_t choice) { return choice <= 2 ? (Scope)(choice + 1) : Off; }

    /** @brief Seconds of "<n>s", "<n>m" or "<n>h" with 1 to 5 digits; 0 for anything else. */
    static uint32_t parseDuration(const char *text, size_t len)
    {
        if (text == nullptr || len < 2 || len > 6)
            return 0;
        uint32_t n = 0;
        for (size_t i = 0; i + 1 < len; i++)
        {
            if (text[i] < '0' || text[i] > '9')
                return 0;
            n = n * 10 + (uint32_t)(text[i] - '0');
        }
        switch (text[len - 1])
        {
            case 's': return n;
            case 'm': return n * 60;
            case 'h': return n * 3600;
            default: return 0;
        }
    }

    /**
     * @brief Scope and seconds of a request: sc one digit 0-3, t 1 to 5 digits; t must lie in 1..kMaxSeconds unless sc is 0.
     * @return false, and nothing written, for anything else.
     */
    static bool parseRequest(const char *sc, size_t scLen, const char *t, size_t tLen, Scope &scope, uint32_t &seconds)
    {
        if (sc == nullptr || scLen != 1 || sc[0] < '0' || sc[0] > '3')
            return false;
        uint32_t n = 0;
        bool digits = t != nullptr && tLen >= 1 && tLen <= 5;
        for (size_t i = 0; digits && i < tLen; i++)
        {
            digits = t[i] >= '0' && t[i] <= '9';
            n = n * 10 + (uint32_t)(t[i] - '0');
        }
        if (sc[0] != '0' && (!digits || n == 0 || n > kMaxSeconds))
            return false;
        scope = (Scope)(sc[0] - '0');
        seconds = sc[0] == '0' ? 0 : n;
        return true;
    }

    /** @brief Sources that may start or end it, bit (1 << Source) each; 0 ends a running one. */
    void allowed(uint8_t mask)
    {
        _allowed = mask & 0x07;
        if (_allowed == 0)
            end();
    }
    uint8_t allowed() const { return _allowed; }
    bool allows(Source source) const { return source <= Console && (_allowed & (1u << source)) != 0; }

    /**
     * @brief Starts it, or replaces the running one with this scope and a new time.
     * @return false, and nothing changes, for a locked source, scope Off or out of range, or seconds outside 1..kMaxSeconds.
     */
    bool start(Source source, Scope scope, uint32_t seconds, uint32_t nowMs)
    {
        if (!allows(source) || scope == Off || scope > Individual || seconds == 0 || seconds > kMaxSeconds)
            return false;
        _startMs = nowMs;
        _durationMs = seconds * 1000u;
        _source = source;
        _scope = scope;
        return true;
    }

    /** @brief Ends it on request of a source; false for a locked source, true otherwise (also when it was off). */
    bool stop(Source source)
    {
        if (!allows(source))
            return false;
        end();
        return true;
    }

    /** @brief Ends it once its time is up; true on that call. */
    bool loop(uint32_t nowMs)
    {
        if (_scope == Off || (uint32_t)(nowMs - _startMs) < _durationMs)
            return false;
        end();
        return true;
    }

    Scope scope() const { return (Scope)_scope; }
    Source source() const { return _source; }
    /** @brief millis() of the last start; a new start with the same scope changes it. */
    uint32_t startMs() const { return _startMs; }
    bool passGroup() const
    {
        const uint8_t s = _scope;
        return s == All || s == Group;
    }
    bool passIndividual() const
    {
        const uint8_t s = _scope;
        return s == All || s == Individual;
    }

    /** @brief Whole seconds left, rounded up; 0 when off. */
    uint32_t secondsLeft(uint32_t nowMs) const
    {
        const uint32_t elapsed = nowMs - _startMs;
        if (_scope == Off || elapsed >= _durationMs)
            return 0;
        return (_durationMs - elapsed + 999u) / 1000u;
    }

  private:
    void end() { _scope = Off; }

    uint32_t _startMs = 0;
    uint32_t _durationMs = 0;
    volatile uint8_t _scope = Off; // byte-atomic, read by the routing path in the receive context
    Source _source = Button;
    uint8_t _allowed = 0;
};
