#include "secure_counter_storage.h"
#if defined(KNX_IP_SECURE) || defined(USE_DATASECURE)

SecureCounterReservation::SecureCounterReservation(const SecureCounterStorage* storage, uint8_t counter, uint64_t interval,
                                                   uint64_t lead)
    : _storage(storage), _counter(counter), _interval(interval), _lead(lead < interval ? lead : (interval ? interval - 1 : 0))
{
}

bool SecureCounterReservation::refresh()
{
    if (_storage == nullptr || _storage->stored == nullptr)
        return false;
    if (_storage->ready != nullptr && !_storage->ready(_storage->context))
        return false;
    uint64_t value = 0;
    _hasStored = _storage->stored(_storage->context, _counter, value);
    _stored = _hasStored ? value : 0;
    _exact = _hasStored && _storage->exact != nullptr && _storage->exact(_storage->context, _counter);
    return true;
}

bool SecureCounterReservation::start(uint64_t factory, uint64_t& first, bool asIs)
{
    if (!refresh() || _storage->request == nullptr)
        return false;
    // an exact value was not used before the restart; it is stored again as a reservation before its first use
    first = _exact ? _stored : !_hasStored && asIs ? factory : (_hasStored ? _stored : factory) + _interval + 1;
    ask(first, true);
    return true;
}

void SecureCounterReservation::ask(uint64_t value, bool urgent)
{
    _requested = value;
    _hasRequested = true;
    (urgent && _storage->requestUrgent != nullptr ? _storage->requestUrgent : _storage->request)(_storage->context, _counter, value);
}

bool SecureCounterReservation::covered(uint64_t value)
{
    if (value > 0xFFFFFFFFFFFFull || !refresh())
        return false; // a frame carries 48 bits
    return _hasStored && !_exact && value <= _stored + _interval;
}

void SecureCounterReservation::reached(uint64_t value)
{
    if (!_exact && _hasStored && value <= _stored + _interval - _lead)
        return;
    if (!_exact && _hasRequested && value <= _requested)
        return;
    if (!refresh() || _storage->request == nullptr)
        return;
    if (!_exact && _hasStored && value <= _stored + _interval - _lead)
        return;
    ask(value, _exact || !_hasStored || value > _stored + _interval);
}
#endif
