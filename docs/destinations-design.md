# Destinations · design

Approved by the user on 2026-12-25, for 0.2.15. For whoever looks at a connection and wants to know, without
leaving the window, what country it goes to and whose it is.

## What it does

- **Country** and **Owner**, in Connections and in the conversations of Packets. They sort, are searched for and are
  exported like the rest. Without the list, the columns are not there.
- The firewall's notice says both of whoever the program wants to talk to.
- *Look up in VirusTotal* and *See whose it is*, with a right click, open a page in the browser.
- *Settings* downloads the list, or a newer one, and says of which month it is.

**Not now:** the country in the History (it does not keep the address of a site with a name), a map, lists of
dangerous addresses, blocking by country.

## Where the data comes from

[DB-IP Lite](https://db-ip.com/db/lite.php), country and ASN, in CSV: one file each, monthly, CC BY 4.0. It has to be
credited with a link: it is in *Settings* and in the README. Looked at and left out: iptoasn.com (public domain, but its
country is where the network is registered).

The country is approximate, and the owner is that of the network: a site behind Cloudflare says Cloudflare.

## Decisions

- **Nothing is downloaded by itself**, and no address is asked about outside. The menu items are the exception, one
  address at a time and when they are pressed.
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

The download itself was only tried against a local server: on the development machine another firewall does not let
this program out.
