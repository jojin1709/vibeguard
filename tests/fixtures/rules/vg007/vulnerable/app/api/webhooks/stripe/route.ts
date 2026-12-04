import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const payload = await req.json();
  if (payload.type === 'invoice.paid') {
    return NextResponse.json({ ok: true });
  }
  return NextResponse.json({ ok: false });
}
