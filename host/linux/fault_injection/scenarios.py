"""Reproducible command mutations after sequence 1 stationary handshake."""

PACKETS = {
    'linear_overspeed': ('CMD 1 2 0.6 0', 'LinearVelocity'),
    'angular_overspeed': ('CMD 1 2 0 1.1', 'AngularVelocity'),
    'acceleration': ('CMD 1 2 0.4 0', 'Acceleration'),
    'nan': ('CMD 1 2 nan 0', 'NonFinite'),
    'infinity': ('CMD 1 2 0 inf', 'NonFinite'),
    'duplicate': ('CMD 1 1 0 0', 'Sequence'),
    'outdated': ('CMD 1 0 0 0', 'Sequence'),
    'malformed': ('CMD nonsense', 'Malformed'),
    'version': ('CMD 2 2 0 0', 'Version'),
}
