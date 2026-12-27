# Destinations · design

Approved by the user on 2026-12-25, for 0.2.15. For whoever looks at a connection and wants to know, without
leaving the window, what country it goes to and whose it is. The bad reputation and the history by country, approved on
2026-12-27, are for 0.2.36.

## What it does

- **Country** and **Owner**, in Connections and in the conversations of Packets. They sort, are searched for and are
  exported like the rest. Without the list, the columns are not there.
- The firewall's notice says both of whoever the program wants to talk to.
- *Look up in VirusTotal* and *See whose it is*, with a right click, open a page in the browser.
- *Settings* downloads the list, or a newer one, and says of which month it is.
- **Bad reputation** marks an address whose network is on a list, in the same places, and there is an alert when a
  program connects to one ([alerts](alerts-design.md)). It is turned on in *Settings*, and blocks nothing.
- **Countries**, in the History: what was received from and sent to each one, and how much of the whole it is.

**Not now:** a map, other lists of dangerous addresses, blocking by country, telling about the first contact with one.

## Where the data comes from

[DB-IP Lite](https://db-ip.com/db/lite.php), country and ASN, in CSV: one file each, monthly, CC BY 4.0. It has to be
credited with a link: it is in *Settings* and in the README. Looked at and left out: iptoasn.com (public domain, but its
country is where the network is registered).

The bad reputation is that of [DROP](https://www.spamhaus.org/drop/), by The Spamhaus
Project: whole networks run by criminals, about 1,900. It is small and strict on purpose, so a mark means something. It is
free, also inside products, if they are credited and the date and the copyright stay with the data.

The country is approximate, and the owner is that of the network: a site behind Cloudflare says Cloudflare.

## Decisions

- **Nothing is downloaded by itself**, and no address is asked about outside. The menu items are the exception, one
  address at a time and when they are pressed. So is DROP, once it has been turned on: it changes every day, and an old
  one accuses whoever has the network now. It is asked for once a day, and an hour later if that fails. The last one
  stays in use meanwhile, and *Settings* says how old it is.
- **The file of DROP being there is what says that it is on.** Turning it off deletes it. It is for the whole machine, so
  through the service only an administrator changes it.
- **Not being on the list says nothing**, and the program says so next to the box.
- **The history keeps the country, not the address**, as it was on that day: what was noted before 0.2.36, or without the
  list, is *Not noted*. A day with countries has one more field, which earlier versions do not read: they set that day
  aside as damaged, without deleting it.
- **The engine looks them up**, because it is the one that sorts, searches and exports. Each country goes with its name
  in both languages, and `Query` says which one to sort by.
- **The files are kept as they come**, compressed and with the month in their name: there is no format of our own nor
  another file with the date. They are read whole when opening and searched in memory.
- **They go to `Program Files\Net Controller`** when there is permission, and otherwise to
  `%LOCALAPPDATA%\Net Controller`. The newest wins. For the service the second one is that of the system account, so no
  other program can hand it a list.
- **Anyone may ask the service to download it:** the address is always the same, the size has a limit and what cannot
  be read is not kept. With this month's already there, nothing is asked for.
- **Windows names the countries** (ICU, in Windows since 2017), and WinHTTP downloads. The only new direct dependency is
  `flate2`, which was already there through others.
- Every 5 seconds the engine looks at whether there is a newer list than the one in use: that is how it finds the one
  that the service, or another window, has brought.

## Measured

On 2026-12-25 with the lists of December 2026 (711,243 and 489,858 ranges, 12 MB compressed): reading them takes
0.34 s, on a thread of its own, and 21 MB of memory; each address, 0.2 µs. 1,500 addresses taken from the ends of
random ranges say the same as a reading by brute force written apart.

On 2026-12-27, for 0.2.36: a million addresses are looked up in a list as long as DROP in 31 ms, and reading it takes
less than 1 ms. A year of history, now with countries, is read in 0.83 s and searched in 0.19 s. The real list of that day,
brought apart, was read whole: its 1,859 networks are found, edges included, and what is just outside them is not.

The download itself was only tried against a local server: on the development machine another firewall does not let
this program out.
