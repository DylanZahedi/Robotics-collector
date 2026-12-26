import React, { useState, useEffect } from 'react';
import { Search, ShieldAlert, BookOpen, Code, Activity, AlertTriangle, Bug, Terminal, ShieldCheck, Zap } from 'lucide-react';
import rawData from '../../data/items.jsonl?raw';

const SEGMENTS = ['All', 'industrial', 'humanoid', 'amr-ugv', 'uav-drone', 'consumer', 'medical', 'middleware'];

export default function App() {
  const [data, setData] = useState([]);
  const [filtered, setFiltered] = useState([]);
  const [search, setSearch] = useState('');
  const [activeSegment, setActiveSegment] = useState('All');
  const [activeSource, setActiveSource] = useState('ALL');

  useEffect(() => {
    try {
      const parsed = rawData
        .split('\n')
        .filter(line => line.trim() !== '')
        .map(line => JSON.parse(line));
      
      parsed.sort((a, b) => new Date(b.published || 0) - new Date(a.published || 0));
      setData(parsed);
      setFiltered(parsed);
    } catch (err) {
      console.error("Error parsing local data:", err);
    }
  }, []);

  useEffect(() => {
    const lowerSearch = search.toLowerCase();
    const result = data.filter(item => {
      const safeTitle = item.title || '';
      const safeSummary = item.summary || '';
      const safeSegments = item.segments || [];
      
      const matchSearch = safeTitle.toLowerCase().includes(lowerSearch) || 
                          safeSummary.toLowerCase().includes(lowerSearch);
                          
      const matchSegment = activeSegment === 'All' || safeSegments.includes(activeSegment.toLowerCase());
      const matchSource = activeSource === 'ALL' || item.source === activeSource.toLowerCase();
      
      return matchSearch && matchSegment && matchSource;
    });
    setFiltered(result);
  }, [search, activeSegment, activeSource, data]);

  const getSourceIcon = (source) => {
    switch(source?.toLowerCase()) {
      case 'nvd': return <ShieldAlert className="w-4 h-4 text-rose-500" />;
      case 'arxiv': return <BookOpen className="w-4 h-4 text-indigo-400" />;
      case 'github': return <Terminal className="w-4 h-4 text-emerald-400" />;
      case 'rvd': return <Bug className="w-4 h-4 text-orange-400" />;
      case 'openalex': return <Activity className="w-4 h-4 text-fuchsia-400" />;
      default: return <Code className="w-4 h-4 text-slate-400" />;
    }
  };

  const getScoreColor = (score) => {
    if (!score) return 'bg-slate-800 text-slate-400 border-slate-700';
    if (score >= 9.0) return 'bg-rose-500/10 text-rose-400 border-rose-500/30';
    if (score >= 7.0) return 'bg-orange-500/10 text-orange-400 border-orange-500/30';
    return 'bg-amber-500/10 text-amber-400 border-amber-500/30';
  };

  return (
    <div className="min-h-screen bg-[#0a0f1c] p-4 md:p-8 font-sans selection:bg-indigo-500/30">
      <div className="max-w-7xl mx-auto">
        
        {/* Header Section */}
        <header className="mb-10 flex flex-col md:flex-row items-start md:items-center justify-between gap-6 border-b border-slate-800/60 pb-8">
          <div>
            <h1 className="text-3xl font-extrabold text-transparent bg-clip-text bg-gradient-to-r from-indigo-400 to-cyan-400 tracking-tight flex items-center gap-3">
              {/* <Zap className="text-indigo-500 w-8 h-8" /> */}
              Robotics Threat Intelligence
            </h1>
            <p className="text-slate-400 mt-2 text-sm max-w-xl leading-relaxed">
              Aggregating vulnerabilities, exploits, and academic research across the cyber-physical ecosystem.
            </p>
          </div>
          <div className="flex items-center gap-4 bg-slate-900/50 p-4 rounded-xl border border-slate-800">
            <div className="text-center px-4 border-r border-slate-800">
              <div className="text-2xl font-bold text-slate-200">{data.length}</div>
              <div className="text-xs text-slate-500 uppercase tracking-wider font-semibold">Total Intel</div>
            </div>
            <div className="text-center px-4">
              <div className="text-2xl font-bold text-indigo-400">{filtered.length}</div>
              <div className="text-xs text-slate-500 uppercase tracking-wider font-semibold">Filtered</div>
            </div>
          </div>
        </header>

        {/* Filters Section */}
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-2xl p-5 mb-8 backdrop-blur-sm">
          <div className="flex flex-col xl:flex-row gap-5">
            
            {/* Search */}
            <div className="flex-1 relative">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-500" />
              <input 
                type="text"
                placeholder="Search CVEs, vendors, or models..."
                className="w-full bg-[#0f1526] border border-slate-700/60 rounded-xl pl-11 pr-4 py-2.5 text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-indigo-500/50 focus:ring-1 focus:ring-indigo-500/50 transition-all shadow-inner"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>

            {/* Source Filters */}
            <div className="flex gap-2 overflow-x-auto hide-scrollbar items-center border-x-0 xl:border-l border-slate-800/80 xl:pl-5">
              {['ALL', 'NVD', 'ARXIV', 'GITHUB', 'RVD', 'OPENALEX'].map(f => (
                <button
                  key={f}
                  onClick={() => setActiveSource(f)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold uppercase tracking-wider transition-all whitespace-nowrap ${
                    activeSource === f 
                      ? 'bg-slate-700 text-white' 
                      : 'bg-transparent text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>

          {/* Segment Pills */}
          <div className="mt-5 flex gap-2 overflow-x-auto hide-scrollbar items-center pt-5 border-t border-slate-800/50">
            {SEGMENTS.map(seg => (
              <button
                key={seg}
                onClick={() => setActiveSegment(seg)}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold uppercase tracking-wider transition-all whitespace-nowrap ${
                  activeSegment === seg 
                    ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 shadow-[0_0_10px_rgba(99,102,241,0.1)]' 
                    : 'bg-slate-800/50 text-slate-400 border border-transparent hover:bg-slate-800 hover:text-slate-300'
                }`}
              >
                {seg}
              </button>
            ))}
          </div>
        </div>

        {/* Data Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {filtered.map((item, idx) => (
            <div key={item.id || idx} className="bg-[#111729] border border-slate-800/80 rounded-2xl p-5 hover:border-slate-600/60 hover:shadow-[0_4px_20px_rgba(0,0,0,0.4)] transition-all duration-300 flex flex-col group relative overflow-hidden">
              
              <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-slate-700 to-transparent group-hover:via-indigo-500/50 transition-colors"></div>

              {/* Card Header */}
              <div className="flex justify-between items-start mb-3 pt-1">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 bg-slate-800/80 rounded-md border border-slate-700/50">
                    {getSourceIcon(item.source)}
                  </div>
                  <span className="text-xs font-bold uppercase tracking-widest text-slate-400">
                    {item.item_type || item.source}
                  </span>
                </div>
                
                <div className="flex gap-1.5">
                  {item.has_poc && (
                    <span className="px-2 py-1 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] font-bold uppercase tracking-wider flex items-center gap-1" title="Exploit/PoC Available">
                      <Terminal className="w-3 h-3" /> PoC
                    </span>
                  )}
                  {item.cvss_score > 0 && (
                    <span className={`px-2 py-1 rounded text-[10px] font-bold border ${getScoreColor(item.cvss_score)}`}>
                      CVSS {item.cvss_score}
                    </span>
                  )}
                </div>
              </div>
              
              {/* Title & Summary */}
              <a href={item.url} target="_blank" rel="noreferrer" className="text-base font-bold text-slate-100 mb-2.5 line-clamp-2 group-hover:text-indigo-400 transition-colors leading-snug">
                {item.title || 'Untitled Record'}
              </a>
              
              <p className="text-slate-400 text-sm mb-5 line-clamp-3 flex-1 leading-relaxed">
                {item.summary || 'No detailed summary provided for this intelligence record.'}
              </p>
              
              {/* Card Footer: Metadata & Tags */}
              <div className="mt-auto flex flex-col gap-3">
                <div className="flex flex-wrap gap-1.5">
                  {item.segments?.map(seg => (
                    <span key={seg} className="bg-slate-800 text-slate-300 border border-slate-700 text-[10px] px-2 py-0.5 rounded-full font-medium capitalize">
                      {seg}
                    </span>
                  ))}
                </div>

                <div className="flex items-center justify-between pt-3 border-t border-slate-800/80">
                  <span className="text-[11px] text-slate-500 font-medium">
                    {item.published || 'Unknown Date'}
                  </span>
                  
                  {item.kinetic_impact && (
                    <span className="flex items-center gap-1.5 text-[11px] font-bold text-rose-400 bg-rose-500/10 px-2 py-1 rounded">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      KINETIC RISK
                    </span>
                  )}
                </div>
              </div>

            </div>
          ))}
        </div>
        
        {filtered.length === 0 && (
          <div className="text-center py-20 border border-dashed border-slate-800 rounded-2xl bg-slate-900/20">
            <ShieldCheck className="w-12 h-12 text-slate-600 mx-auto mb-3" />
            <h3 className="text-slate-300 font-medium text-lg">No intelligence found</h3>
            <p className="text-slate-500 text-sm mt-1">Adjust your filters or search query to see results.</p>
          </div>
        )}
      </div>
    </div>
  );
}