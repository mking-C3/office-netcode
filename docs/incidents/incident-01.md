# Incident 01: The lamp that acted like a fuse

About two weeks into my current role at an AV managed services provider, a projector in a system we actively monitored went silent. I called the cause in our weekly group meeting, days before anyone was on site.

## Symptom

The projector suddenly stopped responding to monitoring.

## Impact

The room was without its projector until a technician could get to the site a few days later.

## Root cause

The projector lamp had shattered. A projector lamp acts like a fuse: when it fails that way, it cuts power to the projector, so the whole device drops off the network at once.

I raised this in our weekly group meeting as my best guess, based on how the device had failed. When the technician went on site a few days later, a shattered lamp is what they found.

## Fix at the source

The lamp was the failed part, and the site visit dealt with it.

## What it showed

Monitoring tells you a device stopped answering. It doesn't tell you why. Knowing how the hardware fails turned a single "not responding" alert into a diagnosis before anyone was on site.
