#!/usr/bin/env python3
"""S16c: refusals and their order for the consumer group commands.
Usage: surveys_s16c.py PORT OUTDIR."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step

s.scene("groups_basics")
t('XADD','s','1-1','f','v')
t('XGROUP','CREATE','s','g','0')

# new consumer, nothing new
t('XGROUP','SETID','s','g','$')
t('XREADGROUP','GROUP','g','x','STREAMS','s','>')
t('XINFO','CONSUMERS','s','g')

# missing GROUP
t('XREADGROUP','COUNT','1','BLOCK','5','STREAMS','s','>')
t('XREADGROUP','COUNT','1','COUNT','5','STREAMS','s','>')
t('XREAD','CLAIM','1','STREAMS','s','0')
t('XREADGROUP','GROUP','g','a','CLAIM','1','STREAMS','s','+')

# + and $
t('XREADGROUP','GROUP','g','a','STREAMS','s','$')
t('XREADGROUP','GROUP','g','a','STREAMS','s','+')

# lowercase syntax
t('xgroup','create','s','g2','0','bogus')
t('xgroup','setid','s','g','0','bogus')
t('xinfo','stream','s','bogus')
t('xgroup','destroy','s','g','x')
t('xinfo','groups','s','x')
t('XGROUP','CREATE','s','g3','0','MKSTREAM','ENTRIESREAD')
t('XGROUP','CREATE','s','g3','0','ENTRIESREAD','1','MKSTREAM')
t('XGROUP','SETID','s','g3','0','MKSTREAM')
t('XGROUP','CREATE','nokey','g3','bad')
t('XGROUP','CREATE','s','g3','bad')
t('XGROUP','CREATE','nokey2','g3','bad','MKSTREAM')
t('EXISTS','nokey2')
t('XGROUP','SETID','s','nog','bad')

# xsetid order
s.scene('refusals_xsetid_order')
t('XADD','t','1-1','f','v'); t('XADD','t','2-1','f','v'); t('XADD','t','3-1','f','v'); t('XDEL','t','3-1')
t('XSETID','t','2-5','MAXDELETEDID','1-0')
t('XINFO','STREAM','t')
t('XSETID','t','2-5','MAXDELETEDID','0-0')
t('XSETID','t','1-5','MAXDELETEDID','3-0')
t('XSETID','t','1-5')
t('XSETID','nokey','bad')
t('XSETID','t','bad','ENTRIESADDED','x')
t('XSETID','t','2-5','ENTRIESADDED','x','MAXDELETEDID','bad')
t('XSETID','t','2-5','MAXDELETEDID','bad','ENTRIESADDED','-1')

# claim force min idle
s.scene('refusals_claim_force_min_idle')
t('XADD','u','1-1','f','v'); t('XGROUP','CREATE','u','g','$')
t('XCLAIM','u','g','c','100000','1-1','FORCE')
t('XPENDING','u','g','-','+','10')
t('XCLAIM','u','g','c','0','1-1','FORCE','RETRYCOUNT','7','IDLE','5000','LASTID','0')
t('XPENDING','u','g','-','+','10')
t('XCLAIM','u','g','c','0','1-1','TIME','99999999999999999')
t('XPENDING','u','g','-','+','10')
t('XCLAIM','u','g','c','0','1-1','RETRYCOUNT','-3')
t('XPENDING','u','g','-','+','10')
t('XCLAIM','u','g','c','0')
t('XCLAIM','u','g','c','0','LASTID','0')
t('XADD','t','1-1','f','v'); t('XADD','t','2-1','f','v'); t('XADD','t','3-1','f','v'); t('XDEL','t','3-1')
t('XSETID','t','1-1')
t('XSETID','t','1-1','ENTRIESADDED','0')
t('XSETID','t','1-1','MAXDELETEDID','1-2')
t('XSETID','t','2-5','ENTRIESADDED','1')
t('XSETID','t','2-5','MAXDELETEDID','2-9')

# xack order
t('XACK','nokey','g','bad')
t('XACK','t','nog','bad')
t('SET','str','x')
t('XACK','str','g','bad')
t('XPENDING','str','g')
t('XINFO','STREAM','str')
t('XINFO','CONSUMERS','str','g')
t('XINFO','CONSUMERS','nokey','g')
t('XINFO','GROUPS','nokey')
t('XREADGROUP','GROUP','g','a','STREAMS','str','>')
t('XREADGROUP','GROUP','g','a','STREAMS','nokey','$')
t('XGROUP','CREATE','str','g','0')
t('XGROUP','DESTROY','str','g')
t('XGROUP','DESTROY','t','nog')
t('XGROUP','DESTROY','nokey','nog')
t('XPENDING','nokey','g','-','+','x')
t('XPENDING','t','nog','bad','+','1')
t('XAUTOCLAIM','str','g','c','0','0')
t('XCLAIM','str','g','c','0','1-1')

# xautoclaim details
s.scene('refusals_xautoclaim_details')
t('XADD','a','1-1','f','v'); t('XADD','a','2-1','f','v'); t('XADD','a','3-1','f','v'); t('XADD','a','4-1','f','v')
t('XGROUP','CREATE','a','g','0'); t('XREADGROUP','GROUP','g','x','STREAMS','a','>')
t('XDEL','a','1-1')
t('XAUTOCLAIM','a','g','y','0','0','COUNT','1')
t('XPENDING','a','g','-','+','10')
t('XDEL','a','2-1','3-1')
t('XAUTOCLAIM','a','g','y','0','0','COUNT','2','JUSTID')
t('XPENDING','a','g','-','+','10')
t('XAUTOCLAIM','a','g','y','0','(2-1','COUNT','100')
t('XAUTOCLAIM','a','g','y','0','5-0')
t('XAUTOCLAIM','a','g','y','0','0','COUNT','922337203685477581')
t('XAUTOCLAIM','a','g','y','0','0','COUNT','922337203685477580')
t('XAUTOCLAIM','a','g','y','-100','0','JUSTID')

# acked trim
s.scene('refusals_acked_trim')
for i in range(1,7): t('XADD','s','%d-1'%i,'f','v')
t('XGROUP','CREATE','s','g','0')
t('XREADGROUP','GROUP','g','a','COUNT','4','STREAMS','s','>')
t('XACK','s','g','2-1','4-1')
t('XTRIM','s','MAXLEN','3','ACKED')
t('XRANGE','s','-','+')
t('XTRIM','s','MINID','6-1','ACKED')
t('XRANGE','s','-','+')
t('XPENDING','s','g')
t('XTRIM','s','MAXLEN','1','KEEPREF')
t('XRANGE','s','-','+')
t('XPENDING','s','g')
t('XADD','s','MAXLEN','0','DELREF','7-1','f','v') 
t('XRANGE','s','-','+')
t('XADD','s','MAXLEN','0','DELREF','8-1','f','v')
t('XADD','s','DELREF','MAXLEN','0','9-1','f','v')
t('XPENDING','s','g')
t('XINFO','STREAM','s')

s.save(os.path.join(OUT, "streams_refusals.json"))
