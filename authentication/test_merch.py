import hashlib
import hmac
import json
from decimal import Decimal
from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from . import merch, shipbubble
from .merch_models import MerchOrder
from .models import AmbassadorCohort, CustomUser, TopSaverRecognition, Transaction

KEY = "sb_prod_test_key"
RATE = shipbubble.CourierRate(courier_id="c1", service_code="s1", courier_name="Rider Co",
                              service_type="pickup", fee=Decimal("2730"), cost=Decimal("2600"),
                              pickup_eta="today", delivery_eta="1-2 days")


@override_settings(SHIPBUBBLE_API_KEY=KEY, MERCH_PICKUP_ADDRESS_CODE="111", PAYSTACK_SECRET_KEY="sk_test")
@patch("authentication.utils.send_push_notification")
@patch("authentication.utils.send_transactional_email", return_value={"sent": 1})
@patch("authentication.shipbubble.fetch_rates", return_value=("tok", [RATE]))
@patch("authentication.shipbubble.validate_address", return_value=222)
class MerchTests(TestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            email="m@example.com", password="x", first_name="Mer", last_name="Ch",
            phone_number="08055001111", wallet=Decimal("20000"))
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def quote(self, variant="white", size="L"):
        return self.client.post("/api/merch/quote/", {
            "variant": variant, "size": size, "name": "Mer Ch", "phone": "08055001111",
            "address": "1 Allen Ave, Ikeja, Lagos"}, format="json")

    def test_catalogue_and_paid_wallet_flow(self, *_):
        home = self.client.get("/api/merch/").json()
        self.assertTrue(home["enabled"])
        prices = {v["key"]: Decimal(str(v["price"])) for v in home["variants"]}
        self.assertEqual(prices, {"white": Decimal("6000"), "black": Decimal("6000"), "purple": Decimal("5000")})
        self.assertFalse(home["free"]["eligible"])

        res = self.quote("purple", "M")
        self.assertEqual(res.status_code, 200, res.data)
        order = res.data["order"]
        # Courier fee 2,730 rounds up to 2,750.
        self.assertEqual((order["shirt_total"], order["delivery_fee"], order["total"]),
                         (Decimal("5000"), Decimal("2750.00"), Decimal("7750.00")))
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data["order"]["status"], "preparing")
        self.user.refresh_from_db()
        self.assertEqual(self.user.wallet, Decimal("12250.00"))
        self.assertTrue(Transaction.objects.filter(user=self.user, transaction_type="debit",
                                                   amount=Decimal("7750.00")).exists())
        # Paying twice is refused.
        again = self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        self.assertEqual(again.status_code, 400)
        self.assertEqual(self.client.get("/api/merch/").json()["active"]["id"], order["id"])

    def test_free_shirt_already_given_outside_app(self, *_):
        cohort = AmbassadorCohort.objects.create(cohort_number=98)
        self.user.ambassador_cohort = cohort
        self.user.free_shirt_given = True
        self.user.save()
        self.assertFalse(self.client.get("/api/merch/").json()["free"]["eligible"])
        order = self.quote("purple").data["order"]
        self.assertEqual(order["shirt_total"], Decimal("5000"))

    def test_influencer_gets_one_free_shirt(self, *_):
        self.user.is_influencer = True
        self.user.save()
        free = self.client.get("/api/merch/").json()["free"]
        self.assertEqual((free["eligible"], free["reason"]), (True, "influencer"))
        order = self.quote("white").data["order"]
        self.assertEqual(order["shirt_total"], Decimal("0.00"))

    def test_insufficient_wallet(self, *_):
        self.user.wallet = Decimal("100")
        self.user.save()
        order = self.quote().data["order"]
        res = self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        self.assertEqual(res.status_code, 400)
        self.assertIn("wallet balance", res.data["error"])

    def test_ambassador_gets_one_free_shirt_pays_delivery(self, *_):
        cohort = AmbassadorCohort.objects.create(cohort_number=99)
        self.user.ambassador_cohort = cohort
        self.user.save()
        self.assertEqual(self.client.get("/api/merch/").json()["free"]["reason"], "ambassador")
        order = self.quote("black").data["order"]
        self.assertEqual((order["shirt_total"], order["total"]), (Decimal("0.00"), Decimal("2750.00")))
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        # Second shirt is paid.
        self.assertFalse(self.client.get("/api/merch/").json()["free"]["eligible"])
        self.assertEqual(self.quote("black").data["order"]["shirt_total"], Decimal("6000"))

    def test_first_time_top_saver_free_and_recognition_filled(self, *_):
        rec = TopSaverRecognition.objects.create(user=self.user, month=11, year=2026, rank=1, first_time_winner=True)
        order = self.quote("white", "XL").data["order"]
        self.assertEqual(order["free_reason"], "top_saver")
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        rec.refresh_from_db()
        self.assertEqual((rec.shirt_size, rec.delivery_cost_acknowledged), ("XL", True))
        self.assertIn("Allen", rec.delivery_address)

    @patch("authentication.merch.requests.post")
    def test_card_payment_via_webhook_is_not_credited_as_savings(self, post, *_):
        post.return_value = MagicMock(json=lambda: {"status": True, "data": {"authorization_url": "https://pay"}})
        order = self.quote().data["order"]
        res = self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "card"}, format="json")
        self.assertEqual(res.status_code, 200, res.data)
        ref = res.data["reference"]
        self.assertTrue(ref.startswith("MFMERCH-"))
        self.assertEqual(post.call_args.kwargs["json"]["amount"], 875000)

        from .views import paystack_webhook_processing
        event = {"event": "charge.success", "data": {
            "reference": ref, "channel": "bank_transfer", "amount": 875000,
            "customer": {"email": self.user.email}, "authorization": {}}}
        savings_before = self.user.savings
        with self.captureOnCommitCallbacks(execute=True):
            paystack_webhook_processing(event, "1.2.3.4", True, {})
        self.user.refresh_from_db()
        self.assertEqual(self.user.savings, savings_before)
        self.assertEqual(MerchOrder.objects.get(pk=order["id"]).status, "preparing")
        # A repeat webhook doesn't double-record.
        paystack_webhook_processing(event, "1.2.3.4", True, {})
        self.assertEqual(Transaction.objects.filter(transaction_id=ref).count(), 1)

    @patch("authentication.shipbubble.get_shipments", return_value=[])
    @patch("authentication.shipbubble.create_shipment",
           return_value={"order_id": "SB-1", "courier": {"name": "Rider Co"}, "tracking_url": "https://t/1"})
    def test_book_courier_and_webhook_updates(self, create, _get, *_):
        order = self.quote().data["order"]
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        obj = MerchOrder.objects.get(pk=order["id"])
        with self.captureOnCommitCallbacks(execute=True):
            merch.book_courier(obj)
        obj.refresh_from_db()
        self.assertEqual((obj.status, obj.shipment_id), ("booked", "SB-1"))

        body = json.dumps({"order_id": "SB-1", "status": "in_transit"}).encode()
        sig = hmac.new(KEY.encode(), body, hashlib.sha512).hexdigest()
        bad = self.client.post("/api/merch/shipbubble-webhook/", body, content_type="application/json",
                               HTTP_X_SHIP_SIGNATURE="nope")
        self.assertEqual(bad.status_code, 401)
        res = self.client.post("/api/merch/shipbubble-webhook", body, content_type="application/json",
                               HTTP_X_SHIP_SIGNATURE=sig)
        self.assertEqual(res.status_code, 200)
        obj.refresh_from_db()
        self.assertEqual(obj.status, "in_transit")

    def test_cancel_refunds_wallet(self, *_):
        order = self.quote().data["order"]
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        merch.cancel_and_refund(MerchOrder.objects.get(pk=order["id"]))
        self.user.refresh_from_db()
        self.assertEqual(self.user.wallet, Decimal("20000.00"))

    def test_customer_cancels_while_packing(self, *mocks):
        push = mocks[-1]
        boss = CustomUser.objects.create_user(email="tolulopeahmed@gmail.com", password="x", first_name="T",
                                              last_name="A", phone_number="08055002222", is_staff=True)
        boss.expo_push_tokens = ["ExponentPushToken[x]"]
        boss.save()
        order = self.quote().data["order"]
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        self.assertTrue(self.client.get("/api/merch/").json()["active"]["can_cancel"])
        # Someone else can't cancel it.
        other = CustomUser.objects.create_user(email="o@example.com", password="x", first_name="O",
                                               last_name="T", phone_number="08055004444")
        stranger = APIClient(); stranger.force_authenticate(other)
        self.assertEqual(stranger.post(f"/api/merch/orders/{order['id']}/cancel/").status_code, 404)
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(f"/api/merch/orders/{order['id']}/cancel/")
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data["order"]["status"], "cancelled")
        self.user.refresh_from_db()
        self.assertEqual(self.user.wallet, Decimal("20000.00"))
        self.assertIn("👕 T-shirt order cancelled", [c.kwargs.get("title") for c in push.call_args_list])
        self.assertIsNone(self.client.get("/api/merch/").json()["active"])
        # Twice is refused.
        self.assertEqual(self.client.post(f"/api/merch/orders/{order['id']}/cancel/").status_code, 400)

    @override_settings(SHIPBUBBLE_API_KEY="")
    def test_disabled_without_key(self, *_):
        self.assertFalse(self.client.get("/api/merch/").json()["enabled"])
        self.assertEqual(self.quote().status_code, 400)


    @patch("authentication.shipbubble.create_shipment",
           return_value={"order_id": "SB-9", "courier": {"name": "Rider Co"}, "tracking_url": "https://t/9"})
    def test_admin_push_and_mobile_requests(self, create, *mocks):
        push = mocks[-1]  # authentication.utils.send_push_notification
        boss = CustomUser.objects.create_user(email="tolulopeahmed@gmail.com", password="x", first_name="T",
                                              last_name="A", phone_number="08055002222", is_staff=True)
        boss.expo_push_tokens = ["ExponentPushToken[x]"]
        boss.save()
        order = self.quote("white", "XL").data["order"]
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        titles = [c.kwargs.get("title") for c in push.call_args_list if c.kwargs.get("user") == boss]
        self.assertIn("👕 New T-shirt order to pack", titles)

        admin_client = APIClient()
        admin_client.force_authenticate(boss)
        listing = admin_client.get("/api/admin/requests/", {"kind": "merch"}).json()
        self.assertEqual(listing["counts"]["merch"], 1)
        item = listing["results"][0]
        self.assertEqual((item["id"], item["size"], item["actions"]), (order["id"], "XL", ["book_courier", "cancel_refund"]))
        # The customer can't use the admin action.
        self.assertEqual(self.client.post(f"/api/admin/requests/merch/{order['id']}/action/",
                                          {"action": "book_courier"}, format="json").status_code, 403)
        with self.captureOnCommitCallbacks(execute=True):
            res = admin_client.post(f"/api/admin/requests/merch/{order['id']}/action/", {"action": "book_courier"}, format="json")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(MerchOrder.objects.get(pk=order["id"]).status, "booked")
        self.assertEqual(admin_client.get("/api/admin/requests/", {"kind": "merch"}).json()["count"], 0)
        # Too late to cancel once booked.
        res = admin_client.post(f"/api/admin/requests/merch/{order['id']}/action/",
                                {"action": "cancel_refund", "reason": "x"}, format="json")
        self.assertEqual(res.status_code, 400)

    def test_mobile_requests_cancel_refund(self, *_):
        boss = CustomUser.objects.create_user(email="janet.adegbenro@gmail.com", password="x", first_name="J",
                                              last_name="A", phone_number="08055003333", is_staff=True)
        order = self.quote("black", "M").data["order"]
        self.client.post(f"/api/merch/orders/{order['id']}/pay/", {"method": "wallet"}, format="json")
        admin_client = APIClient()
        admin_client.force_authenticate(boss)
        url = f"/api/admin/requests/merch/{order['id']}/action/"
        self.assertEqual(admin_client.post(url, {"action": "cancel_refund"}, format="json").status_code, 400)
        res = admin_client.post(url, {"action": "cancel_refund", "reason": "Out of stock"}, format="json")
        self.assertEqual(res.status_code, 200, res.content)
        self.user.refresh_from_db()
        self.assertEqual(self.user.wallet, Decimal("20000.00"))
        self.assertEqual(MerchOrder.objects.get(pk=order["id"]).status, "cancelled")


@override_settings(SHIPBUBBLE_API_KEY=KEY, MERCH_PICKUP_ADDRESS_CODE="111", GOOGLE_PLACES_API_KEY="gp_test")
@patch("authentication.shipbubble.fetch_rates", return_value=("tok", [RATE]))
@patch("authentication.shipbubble.validate_address", return_value=222)
class MerchAddressTests(TestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            email="addr@example.com", password="x", first_name="Ad", last_name="Dr",
            phone_number="08055002222", wallet=Decimal("0"))
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def test_saved_address_from_kyc_then_last_order(self, *_):
        home = self.client.get("/api/merch/").json()
        self.assertEqual(home["saved_address"], "")  # default "Enter Address" is not an address
        self.assertTrue(home["address_search"])
        self.user.address = "5 Kyc Street, Yaba, Lagos"
        self.user.save()
        self.assertEqual(self.client.get("/api/merch/").json()["saved_address"], "5 Kyc Street, Yaba, Lagos")
        res = self.client.post("/api/merch/quote/", {
            "variant": "white", "size": "L", "name": "Ad Dr", "phone": "08055002222",
            "address": "9 New Road, Ikeja, Lagos", "lat": 6.6, "lng": 3.35}, format="json")
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(self.client.get("/api/merch/").json()["saved_address"], "9 New Road, Ikeja, Lagos")

    @patch("authentication.places.requests.post")
    @patch("authentication.places.requests.get")
    def test_address_suggest_and_place(self, get, post, *_):
        post.return_value = MagicMock(status_code=200, json=lambda: {"suggestions": [{"placePrediction": {
            "placeId": "P1", "text": {"text": "Allen Avenue, Ikeja, Lagos, Nigeria"},
            "structuredFormat": {"mainText": {"text": "Allen Avenue"}, "secondaryText": {"text": "Ikeja, Lagos"}}}}]})
        res = self.client.get("/api/merch/address/suggest/", {"q": "Allen Av", "session": "s1"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["results"][0]["place_id"], "P1")
        self.assertEqual(post.call_args.kwargs["json"]["includedRegionCodes"], ["ng"])
        # Too short: no lookup.
        self.assertEqual(self.client.get("/api/merch/address/suggest/", {"q": "Al"}).json()["results"], [])
        get.return_value = MagicMock(status_code=200, json=lambda: {
            "formattedAddress": "Allen Ave, Ikeja, Lagos, Nigeria", "location": {"latitude": 6.6, "longitude": 3.35}})
        res = self.client.get("/api/merch/address/place/P1/", {"session": "s1"})
        self.assertEqual(res.json(), {"address": "Allen Ave, Ikeja, Lagos, Nigeria", "lat": 6.6, "lng": 3.35})

    def test_address_search_needs_login(self, *_):
        self.client.force_authenticate(None)
        self.assertEqual(self.client.get("/api/merch/address/suggest/", {"q": "Allen"}).status_code, 401)
