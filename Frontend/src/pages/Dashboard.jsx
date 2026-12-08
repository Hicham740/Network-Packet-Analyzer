import CapturePanel from "../components/CapturePanel";
import PacketDetails from "../components/PacketDetails";
import PacketTable from "../components/PacketTable";
import Panel from "../components/Panel";
import ProtocolDonut from "../components/ProtocolDonut";
import StatisticsCards from "../components/StatisticsCards";
import TrafficChart from "../components/TrafficChart";
import { useCapture } from "../state/CaptureContext";
import { formatNumber } from "../utils/format";

export default function Dashboard() {
  const { series, stats, packets } = useCapture();

  return (
    <div className="space-y-3">
      <CapturePanel />
      <StatisticsCards />

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Panel
          title="Traffic overview"
          meta="packets and data per second"
          actions={
            <span className="panel-sub">
              {stats.totalPackets
                ? `${formatNumber(stats.totalPackets)} pkts total`
                : "no traffic"}
            </span>
          }
          bodyClassName="p-3"
        >
          <TrafficChart series={series} />
        </Panel>

        <Panel
          title="Protocol distribution"
          meta={`${formatNumber(packets.length)} in view`}
          bodyClassName="p-3"
        >
          <ProtocolDonut protocols={stats.protocols} />
          <div className="mt-3 border-t border-edge/70 pt-2 font-mono text-[9px] leading-4 text-dim">
            DNS is classified before UDP; ARP is counted separately from IPv4.
          </div>
        </Panel>
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_360px]">
        <PacketTable />
        <PacketDetails />
      </div>
    </div>
  );
}
