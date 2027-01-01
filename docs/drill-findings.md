# What breaking it taught me

I ran the service on a local three-node cluster and broke it on purpose. These are the problems that turned up. All of them were on a test cluster, so nobody was affected.

## Both web pods vanished when the database did

**What happened.** With the database off for 20 seconds, 13 of 45 requests got no answer at all. I expected each one to get a 503 telling the caller to try again.

**Why.** The readiness check asked the database. When it went away, Kubernetes saw two pods that weren't ready and stopped sending them traffic, so nothing was left to give the polite answer.

**Fix.** The database is now checked once, when a new version starts. After that, readiness only means the web process is alive. A release still can't go live without a working database. Run again, 20 requests were accepted, 10 got a 503, and none went unanswered.

## My first outage test didn't test an outage

**What happened.** The first version of the database drill passed with zero refused requests, which looked great.

**Why.** It deleted the database pod, and Kubernetes replaced it so fast that the requests just waited. The drill never checked that the database had been gone.

**Fix.** It now keeps the database off for 20 seconds and fails unless it sees 503s and a new database start time. That version is the one that found the problem above.

## A fresh install failed if the database was slow

**What happened.** On a new cluster the migration started first, couldn't find the database, and exited. Kubernetes waits longer after each failure, so the install ran out of time.

**Why.** The order pods start in isn't guaranteed.

**Fix.** The migration waits up to 90 seconds for the database.

## Still open

- There is one database. Losing it stops new scans until it's back, and restoring a backup can lose up to a day of requests. A managed database with a standby is the answer for real use.
- A crashed worker's scan waits for its lease, up to 30 seconds, before another picks it up. A shorter lease would be quicker, but a slow network could then cause double work.
