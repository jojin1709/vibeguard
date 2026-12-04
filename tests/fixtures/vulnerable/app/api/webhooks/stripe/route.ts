import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') {
    // Grant pro access without verifying stripe-signature
    console.log('Upgrading user', event.data.object.client_reference_id);
  }
  return NextResponse.json({ received: true });
}
