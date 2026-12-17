from sniffer_core import *
import json

# ---- path templating
raw = ['/api/orders/98123/items','/api/orders/45102/items','/api/orders/550e8400-e29b-41d4-a716-446655440000/items',
       '/api/v1/items','/api/v2/items','/api/v3/items',
       '/api/users','/api/orders','/api/products',
       '/u/alice','/u/bob','/u/carol',
       '/page/1','/page/2',
       '/shop/nike-air-max-i.123456.7890123/reviews']
sh=lambda *a:{(x,'str') for x in a}
def shape_of(p):
    if p=='/api/users': return sh('name')
    if p=='/api/orders': return sh('sku')
    if p=='/api/products': return sh('list')
    if p.startswith('/u/'): return sh('handle','bio')
    if p.startswith('/page/'): return sh('rows','total_pages')
    if p.endswith('/reviews'): return sh('stars','text')
    if '/v' in p[:8]: return sh('v_items')
    return sh('line','qty')
root=N()
for p in raw:
    insert(root,[x for x in p.split('/') if x], shape_of(p))
collapse(root)
for p in raw:
    print(f'{p:60s} -> {name_params(template(root,[x for x in p.split("/") if x]))}')

# ---- schema + drift
r1={"id":1,"email":"a@b.com","items":[],"total":500,"note":None}
r2={"id":2,"email":"c@d.com","items":[{"sku":"x","qty":1}],"total":500.5,"note":"hi"}
r3={"id":3,"email":"e@f.com","items":[{"sku":"y","qty":2,"gift":True}],"total":10,"note":None}
s=S()
for r in (r1,r2,r3): s.add(r)
print('\nskeleton:',json.dumps(skeleton(r2)))
print('total kind:',kind(s.fields['total']),' note kind:',kind(s.fields['note']))
print('items elem kind:',kind(s.elem if False else s.fields['items'].elem),
      ' gift optional:',optional(s.fields['items'].elem,'gift'),' sku optional:',optional(s.fields['items'].elem,'sku'))
tests={
 'same shape':{"id":4,"email":"x@y.com","items":[],"total":1,"note":None},
 'new field':{"id":4,"email":"x@y.com","items":[],"total":1,"note":None,"promo":"a"},
 'type change total->str':{"id":4,"email":"x@y.com","items":[],"total":"1","note":None},
 'items elem type change':{"id":4,"email":"x@y.com","items":[{"sku":5,"qty":1}],"total":1,"note":None},
 'email missing (n=3)':{"id":4,"items":[],"total":1,"note":None},
 'envelope change':{"data":{"id":4}},
}
for k,v in tests.items():
    viol=evaluate(s,v); print(f'{k:26s} d={drift_score(viol):.2f}  {sorted(viol)}')
# more samples -> confidence grows
s2=S()
for i in range(30): s2.add({"id":i,"email":"a@b.com","total":i})
v=evaluate(s2,{"id":1,"total":1}); print('\nemail missing (n=30): d=%.2f'%drift_score(v))
m=DriftMonitor(); print([m.feed(d) for d in (0,.1,.6,0,.7,.8,.9)])
