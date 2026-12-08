# Incident 03: A phase 2 mismatch outside my config

A client's site-to-site VPN failed with a phase 2 mismatch, and the cause didn't appear to be anywhere in my side of the configuration.

## Symptom

The tunnel failed at phase 2, the stage where the two ends agree on how to protect the traffic between the sites.

## Impact

Traffic that depended on the tunnel couldn't pass between the two sites.

## Root cause

A phase 2 mismatch between the two ends of the tunnel. My configuration didn't show the problem, which pointed at a difference on the client's end.

## Fix at the source

I pasted the FortiGate debug output into Claude to help narrow down where the two ends disagreed. The debug output shows each step of the negotiation from my side, so it shows where the other end's settings differ even when I can't see their configuration.

## What it showed

When my config looks right and the tunnel still fails, the debug output is the evidence that settles which side needs the change.
