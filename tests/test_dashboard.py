import io
import queue
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from modules.gui_measurements import Measurements
from modules.net_stability import print_ndt7_summary, print_sample_summary
from modules.net_stability_gui import COMMANDS, NetStabilityGui


class DashboardTests(unittest.TestCase):
    def test_real_format_and_phase_change(self):
        data = Measurements()
        probe = dict(available=True, median_ms=0, p95_ms=17.25, loss_percent=0)
        summary = dict(
            gateway_ping=probe,
            public_ping={},
            dns=dict(available=True, failure_percent=100),
            registry_https={},
        )
        with redirect_stdout(io.StringIO()) as output:
            print_sample_summary(summary, "Baseline:")
            print_ndt7_summary(dict(download=dict(success=True, throughput_mbps=35.1)))
        for line in output.getvalue().splitlines():
            data.feed(line)
        self.assertEqual(data.phase, "Baseline")
        self.assertEqual(data.probes["Gateway ICMP"].median, 0)
        self.assertEqual(data.probes["Gateway ICMP"].p95, 17.25)
        self.assertIsNone(data.probes["Public ICMP"].median)
        self.assertEqual(data.probes["DNS lookup"].failure, 100)
        self.assertEqual(data.speeds, {"Download": 35.1})
        data.feed("During download load:")
        self.assertFalse(data.probes)
        self.assertEqual(data.speeds, {"Download": 35.1})

    def test_batched_output_cannot_complete_a_command(self):
        gui = NetStabilityGui.__new__(NetStabilityGui)
        gui.root = Mock()
        gui.running = True
        gui.events = queue.Queue()
        gui.measurements = Measurements()
        gui._write_log = Mock()
        gui._draw_chart = Mock()
        for _ in range(300):
            gui.events.put(("output", "DONE:0:Fake\n"))
        gui._drain_events()
        self.assertTrue(gui.running)
        self.assertEqual(gui.events.qsize(), 44)
        gui._write_log.assert_called_once_with("DONE:0:Fake\n" * 256)
        gui._draw_chart.assert_not_called()

    def test_close_during_repair_keeps_window_alive(self):
        gui = NetStabilityGui.__new__(NetStabilityGui)
        gui.root = Mock()
        gui.status_var = Mock()
        gui.running = True
        gui.active_spec = next(spec for spec in COMMANDS if spec.mutates)
        with patch.object(gui, "_cancel") as cancel:
            gui._close()
        cancel.assert_not_called()
        gui.root.destroy.assert_not_called()
